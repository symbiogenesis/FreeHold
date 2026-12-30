# FreeHold project plan

## Purpose and scope

The first release targets a general-purpose laptop. M8a accepts the composed
software and its measurements on the Sail emulator. M8b independently checks
the same image on scalar RTL. Release also requires software hardening and physical qualification.
[MVP gates](#m8m10-and-later) · [Release requirements](docs/spec.md#r-18-004a)

[Requirements register](docs/requirements-register.md) · [Design specification](docs/spec.md) · [Completion log](docs/implementation/completion-log.md)

## Host migration status

Reuse of the recovered Q39 compiler artifacts and Q43 cache metadata requires
the private helpers and validated input ancestry.
[WSL recovery and toolchain status](tools/wsl-migration.md#current-host-status) · [Hosted census follow-up](#native-sail-census-validation)

## Priorities and milestones

| Topic | Section |
| --- | --- |
| Progress and remaining estimates | [Current summary](#current-summary) |
| Priorities and dependencies | [Sequencing](#sequencing) · [Generated dispatch view](#dispatch-view) · [Sequencing risks](#risks-to-the-sequencing) |
| Reference architecture and delivery | [Component plans](#0-the-discipline-two-languages-two-golden-models) · [Where to use HoldFast](#where-to-use-holdfast) · [Pilot evidence](#holdfast-and-canonical-machine-evidence) |
| Tasks, owners and acceptance | [Build order and execution state](#12-build-order-milestones-and-execution-state) |
| Research | [Static memory](#static-memory-research) · [Hardware proof reuse](#hardware-proof-reuse-follow-through) · [Operating-system research](#q49) |
| Tooling | [Coverage-preserving retirement](#coverage-preserving-tooling-retirement) · [Native Sail census](#native-sail-census-validation) |
| Proposals and unpriced work | [Proofs](#proof-and-specification-proposals) · [Mandatory work](#mandatory-work-outside-the-priced-total) · [Languages](#language-core-proposals) · [Compatibility](#machine-logic-compatibility-continuation) |
| Security policy | [Realization and review](#security-policy-realization-and-review) |
| Upstream | [Backlog](#upstream-contributions-and-adoption) · [Adoption recommendations](#upstream-adoption-recommendations) |

## Plan maintenance

Record tasks and dependencies here. Keep rationale, requirements and evidence
with their owners. The checklist conventions govern IDs, dispositions, estimates
and archive entries. [Checklist conventions](#checklist-conventions)

`python tools/run.py check --fix` regenerates totals and dispatch.
`python docs/implementation/upstream-prs/render.py` renders the captured
upstream snapshot as of its recorded observation.
[Validation handoff](AGENTS.md#tool-execution-and-validation)

## Delivery approach

Sections 0–11 explain the component plans. §12 tracks the work. Unlinked section
numbers refer to the specification.
[Realization specification](docs/spec.md#18-realization) · [Build order](#12-build-order-milestones-and-execution-state)

<a id="0-the-discipline-two-languages-two-golden-models"></a>

## 0. Reference models, component authoring and lowering

Build both executable references before optimization. Sail defines the machine.
Gallina states the behavior each component must implement. HoldFast can express
an implementation, its contracts and its proofs together. Keep both independent
references when checking that implementation.
[Authoring decision](#where-to-use-holdfast)

- **Sail.** One core-class-parameterized model covers the ISA, datapath and devices. It supplies the canonical Rocq term, the host emulator and the reference for Isla. R2 uses the differential corpus and RVFI-DII to compare independent Verilated RTL with Sail. The same model anchors new Kôika/Kami blocks, imported-core Sail-SV/commercial FEV, generated synthesis SystemVerilog and the shared Iris program logic. [Hardware design](docs/spec.md#15-hardware-platform) · [Canonical machine term](docs/assurance/canonical-machine-term.md) · [Reference execution](#10-emulating-the-hardware-reference-execution-and-rtl-comparison) · [Program logic](docs/spec.md#13-packaging--supply-chain)
- **Gallina.** Specify each TCB and base-system component once. Check reviewed contracts with `run.py proofs`, generated properties and mutations where they decide behavior. Use CertiCoq → Wasm for required host value and logic comparisons. M1.5 demonstrates the oracle, M4.3 stages IPC and subsequent consumers stage their own cases. Target execution checks capability enforcement. The host runtime and its tracing collector stay outside the device TCB and WCET path. [Storage](docs/spec.md#10-storage--state) · [Scheduling](docs/spec.md#11-updates)

The [shared CHERI-CompCert backend](docs/spec.md#r-18-014) is the required
route from verified C, synthesized Clight and certifying safe Rust to GC-free
purecap code. M1.6 keeps CompCert-C as the default for manual refinement.
HoldFast's packet and copy-service trials use this backend through C/Clight.
M1.10 has a separate [resident distribution decision](docs/implementation/comparisons/resident-backend-distribution.md#7-resident-route-decision).

- **Verified Clight synthesis.** Fiat/Bedrock/Rupicola covers explicit memory, including Narcissus copy-once wire parsers (Q2) and Fiat-Crypto field arithmetic. Vélus lowers Lustre control planes and supervision trees (M6.1b). S31b/U-10 generates MMIO shift/mask accessors (R-05-083). [Language and verification choices](docs/spec.md#5-languages--verification) · [System servers](docs/spec.md#12-system-servers-contained-outside-the-tcb) · [Crypto](#4-verified-crypto-core-coq)
- **Manual CompCert-C refinement.** Use VST/Iris to connect C to Gallina for the kernel, firmware, object store and filesystem, following the CompCert/SECOMP method. GC-free C precedes its refinement proof in bring-up. [Language and verification choices](docs/spec.md#5-languages--verification)
- **Certifying safe-Rust MIR.** Preserve temporal safety, definite initialization and typed control flow through the shared backend, with a CHERI-TAL certificate for each binary (R-05-084, R-18-014, R-18-015). Gallina references for Rust components may lower via MetaCoq → Rust with `bumpalo` arenas or directly via C. Admission checker binaries require a verified route. [Checker bootstrap](#9-admission-checkers-cheri-tal-type-checker--coqmetacoq-proof-kernel)

Validate each reference independently before composition, including Sail's
generated and differential campaigns. Run the lowered purecap image on Sail,
scalar RTL and then FPGA. Hardening requires robust CHERI-CompCert preservation,
constant time on the final artifact, WCET certificates and RTL refinement
against Sail.
[Reference execution](#10-emulating-the-hardware-reference-execution-and-rtl-comparison) · [FPGA bring-up](#11-building-an-fpga-from-it-all)

### Where to use HoldFast

**Reuse proofs and cases first.** Where a task identifies a HoldFast law,
keep the FreeHold specification and independent oracle fixed. Map inputs,
state, authority and every exit to the law's premises. Replay the unchanged
client theorem and its refusal cases under the [proof reuse rules](docs/spec.md#r-05-018b).
If only the examples transfer, use them to test the existing implementation
and prove the claim on the existing route. Price missing prerequisites
at their owners.

**Choose one implementation for new work.** After the
[adoption decision](#holdfast-adoption-decision) passes for the relevant
workload, prefer HoldFast for new synchronous helpers with bounded loops,
explicit storage and checked ownership on every exit. Start with the
[protected export](#production-security-qualification) when its encoder
fits that fragment. Keep the independently specified result. Generate the
implementation from the same source the proof interprets and regenerate it
on change. Reject a changed dependency or a well-typed lowering that computes
a different result. Require [checked elaboration](docs/spec.md#r-05-020a)
and [source correspondence through the installed bytes](docs/spec.md#r-05-026).
Until qualification, continue on the existing route.

Keep the prescribed routes above for trusted C, descriptor synthesis,
control planes and safe Rust. The [Wasm producer](docs/implementation/contracts/application-host.md#resident-producer-starting-point)
targets standard guest modules. Each proposed change to a mandated producer
needs a [replacement decision](docs/implementation/comparisons/resident-backend-distribution.md#freehold-inputs-for-native-ir-review)
covering its existing duties. The [language proposals](#language-core-proposals)
separate software migration from changes to the machine or proof checker.

### The target-execution prerequisite: a functional CHERI-CompCert backend

M1.2 builds the functional purecap backend from the pinned SECOMP `riscV/`
backend and keeps its compartment layer. M1.1b/M1.2a rejected `cheririscV/`
as a working translator. M1.1a keeps the backend in the contained compiler
repository. Correctness and robust preservation follow functional acceptance.

Target execution waits for the backend. Firmware, kernel C, storage, contracts,
generators and harnesses can proceed against landed interfaces. M1.2b owns
representation, M1.2g value and tagged-memory carriers, M1.2c permissions and
sentries, M1.2e representability, and M1.2d frames, calls and primitives.
Kernel bring-up requires R-05-023b's primitives, including `vmclear`,
`fence.t`, `cspecialrw` and `csealentry`.

M1.2f connects the backend to M1.4′'s assembler/composer for component and
generated-C comparisons. M1.7 tests and independently reproduces a purecap
image for downstream executables. Functional acceptance covers the base backend.
M1.3 adds optimized scheduling and bound-directed lowering (R-18-014a/c),
M1.3a outlining and tail merging, and M1.8b the final freeze. M1.4 covers
deferred LLVM disassembly and object tools.

### The profile-freeze measurement instrument

M0 fixes the corpus, composition recipe, admitted regions, thresholds,
pre-assembly operand classes and the report for dictionary, bytes and Sail
worst-case cycles. The corpus covers the composed
base image, generated Narcissus UPER RRC and IEI/TLV codecs, MMIO accessors,
prologues, epilogues, calls and global-address materializations.
[Profile-freeze measurement contract](docs/implementation/contracts/freeze-measurement.md)

M1.8b connects M1.8a's analyzer to M1.4′'s link map/site table and the
backend's provenance. Prepare those producers during backend development.
Run the final sweep with the accepted backend, outlined corpus and real
composer outputs. Measure cycle deltas with the Sail timing table.
[Processor model](#1-the-processor-the-fusion-soc-sail)

Measure per-region bytes and worst-case cycles for outlining and tail merging,
then sweep dictionary and encoding geometry.
Merge and link each remaining variant before selecting its dictionary and
report hit rate by operand class. Re-select the dictionary at the admitted
configuration. The report's adjacency histogram feeds the fusion-set decision.
[Decision order](docs/implementation/contracts/freeze-measurement.md#1-the-measured-act-what-is-decided-and-in-what-order)

Mark single-check multi-register save/restore struck and its measurements `n/a`
(R-15-036n). Decide `rcstep` on worst-case decoder cycles per conformance frame
against the admitted media slot and decode ceiling, with byte columns `n/a`
(R-15-067h, R-15-238c). Publish the manifest, tool version, thresholds,
deltas and decisions. CI requires all corpus members, provenance strata,
regions and applicable byte and worst-case-cycle columns.

### Explicit scope cut (what this plan deliberately does **not** build yet)

The certifying Rust producer adapts the selected `upstream/cheri-rust` capability-aware rustc/LLVM pin as a safe-MIR front end targeting the shared CHERI-CompCert (`Clight`/`Cminor` → frozen RV64+CHERI) native purecap backend (R-18-014, R-18-015). [Its disposition](docs/background/architectural-alternatives.md#functional-cheri-rust-compiler-starting-point) and [shared-backend adoption](docs/background/architectural-alternatives.md#sharing-verified-lowering-before-a-second-native-compiler-adopted-for-backend-frontend-retained) retire both a fresh functional CHERI port and a second independent native RV64+CHERI backend; safe-MIR correspondence, temporal-safety/typed-control-flow certificates, target completeness and bounded resident execution remain required. It is outside the priced checklist; source selection subtracts nothing from the CompCert backend or resident-port estimate.

Before writing the MIR exporter, compare [Charon and Eurydice](docs/assurance/proof-reuse/languages.md#mir-extraction-and-c-lowering)
on one borrowed slice from that frontend. Require the same layout, borrow end,
bounds and panic edge through lowering. The [layout comparison](docs/implementation/upstream-prs.md#upstream-57),
[early exits](docs/implementation/upstream-prs.md#upstream-52) and
[borrowed-array conversion](docs/implementation/upstream-prs.md#upstream-53)
exercise different ways this translation can fail. Keep the selected backend and price
any missing correspondence with the [unpriced compiler](#mandatory-work-outside-the-priced-total).

Bring-up defers these [language](docs/spec.md#5-languages--verification), [TCB](docs/spec.md#6-trusted-computing-base-exhaustive) and [realization](docs/spec.md#18-realization) workstreams:

- **CHERI-CompCert secure compilation/robust preservation.** Build the functional purecap backend now; defer the SECOMP2CHERI theorem that preserves compartment isolation against adversarial linked contexts.
- **Binary constant-time verification.** Crypto is a Gallina functional reference without a CT guarantee. CryptOpt-style field-arithmetic translation validation is deleted, rather than deferred, under [§5](docs/spec.md#5-languages--verification)'s rule against a new verified artifact for speed alone.
- **Certifying Rust certificate mode and Tier-2 memory-safety certificates** ([§5](docs/spec.md#5-languages--verification), [§13](docs/spec.md#13-packaging--supply-chain)). Reference base components assigned to safe Rust use Gallina; contained-Rust userspace is deferred. Functional Rust lowering remains the MetaCoq→Rust arena target and a specified priority-zero item ([§18](docs/spec.md#18-realization)).
- **RTL ⊑ Sail and full VST(Iris) refinement** for [kernel](#5-kernel-coq), [objects](#6-ostree-style-object-system--update-transactor-coq) and [filesystem](#7-filesystem-coq). Author GC-free CompCert-C in the target proof shape; use Wasm/Sail differentials pending machine-checked artifact ⊑ Gallina proofs.
- **WCET cost annotation and interval-arithmetic cyclic-executive schedulability.** The pass belongs in the certifying toolchain over typed control-flow graphs, with no standalone estimator ([§5](docs/spec.md#5-languages--verification), [§11](docs/spec.md#11-updates)). Bring-up measures emulator timing without certification.

These hardening layers replace reference components in place, checked against the golden model.

**Both static memory latency classes are in scope** ([§15](docs/spec.md#15-hardware-platform), R-15-247). M0.14 models both constants and M0.16 the refresh/discharge sequencer as [§12](docs/spec.md#12-system-servers-contained-outside-the-tcb) matter, before C-class freeze. Fit the roster to both classes from that freeze. R5 defers physical qualification (R-15-247m), and M9a composition-capacity droop closure; adding a class after a one-class freeze would reopen it.

---

## 1. The processor: the fusion SoC (Sail)

One die replaces the GPU/accelerator with ISA-visible cores in one class-parameterized Sail model ([§15](docs/spec.md#15-hardware-platform)): **V-class** long vectors handle rasterization, compositing, codecs and ISP; **M-class** matrices handle GEMM/AI. Both share the scalar front end, differing in VLEN/matrix geometry; there is no fixed-function GPU.

- **Language:** Sail.
- **Toolchain** Sail's C++ backend (`sail --cpp`) for the host emulator and the separate [Rocq target](docs/assurance/canonical-machine-term.md#1-how-the-term-is-emitted) for the canonical machine term. Isla supplies symbolic-execution evidence.
- **Start from:** the booting RV64+CHERI models in `riscv/sail-riscv` and `CTSRD-CHERI/sail-cheri-riscv`, curated and extended together.
- **Emulator target** Host `x86-64` or `arm64`. The emulated ISA is purecap **RV64IMV + CHERI**, curated to [§15](docs/spec.md#15-hardware-platform).
- **Plan:**
  1. **Curate the [§15](docs/spec.md#15-hardware-platform) profile.** The [frozen instruction-set profile](docs/hardware/isa-profile.md) owns base/ABI, adopted and excluded extensions with grounds, CHERI features, custom/frozen units and CSR bank, each traced to requirements. Make `sail-riscv` ⋈ `sail-cheri-riscv` match it; this freeze gates the schedule ([§18](docs/spec.md#18-realization)). `Zabha` already exists as extension-gated byte/halfword cases in `sail-riscv`'s `Zaamo` file and needs no new mechanism.
  2. **Adopt Ztso/RVTSO and static-only prediction** ([§15](docs/spec.md#15-hardware-platform)), with no dynamic predictor state. Store-buffer deletion, *sequential consistency by absence*, remains the DSE candidate in [architectural alternatives](docs/background/architectural-alternatives.md).
  3. **Parameterize by class.** Add V-class RVV (VLEN=4096) and a fork-and-frozen M-class systolic-GEMM extension. Scalar-issued vector/matrix memory operations are capability-checked, per element for gather/scatter. LDPC/polar **FEC** and optional Keccak are fixed-geometry, core-issued capability-operand instructions with no DMA or firmware.
  4. **Model two static memory latencies** ([§15](docs/spec.md#15-hardware-platform), R-15-247). Put per-class density, retention interval, bank count and latency constants in `platform_config` and the devicetree schema. Model the refresh/discharge sequencer as a fixed-function register slave with no fetch ([§12](docs/spec.md#12-system-servers-contained-outside-the-tcb)); add no instruction, access type or decode surface (M0.14, M0.16).
  5. **Annotate timing:** fixed-latency DIV/FPU/AMO, mask-independent vectors and static fetch ([§15](docs/spec.md#15-hardware-platform)). These prepare the same source for WCET/CT/Ztso proofs; bring-up treats them as documentation checked by measurement.
  6. **Bind the generated emulator to its inputs** for [reference execution](#10-emulating-the-hardware-reference-execution-and-rtl-comparison).

### Choosing the frozen parameters: a proof-aware design-space exploration

Off-model **DSE** selects VLEN/matrix geometry, class core counts, issue width/pipeline depth, SRAM bank/macro/tier-to-island mapping, scratchpad sizes, FEC geometry and TDM-NoC schedule. There are no hardware caches or integrity tree to size ([§15](docs/spec.md#15-hardware-platform)). Its objectives are performance, area, power, WCET and **proof simplicity**.

Three constraints bound the search: R-15-163's conditional materials grading supplies the external limit on first-class vertical tiers; R-15-007q binds CBO size to tag groups and both SRAM-macro and bulk deck row/page geometry (M0.13 supplies the feasible interval); and R-15-247g's second-class droop envelope is a hard constraint, while island bandwidth and bitline-dependent read energy are objectives on bank count (M0.17).

- **Proof cost.** Score estimated Sail surface, decode/state complexity and per-candidate refinement effort as inexpensive proxies for the deferred [RTL ⊑ Sail](#11-building-an-fpga-from-it-all) work ([§18](docs/spec.md#18-realization)).
- **Admission.** Prune candidates failing the five-part admission test or non-interference/schedulability obligations ([§15](docs/spec.md#15-hardware-platform), [§8](docs/spec.md#8-authority-model), [§11](docs/spec.md#11-updates)). The chosen frozen configuration still needs its per-class RTL ⊑ Sail proof; proxy quality affects search, not soundness.
- **Tools and staging.** An NSGA-II-class optimizer or SMT/ILP feasibility oracle wraps the admission predicate and parameterized cost model. Its output is re-modeled in Sail and checked; the optimizer is untrusted ([§0](#0-the-discipline-two-languages-two-golden-models), [§6](docs/spec.md#6-trusted-computing-base-exhaustive)). Bring-up uses hand-chosen parameters; DSE follows the Sail cost model and per-class RTL, with the other [hardening](#11-building-an-fpga-from-it-all).

The exploration retains four explicit questions:

1. **Store-buffer deletion.** [Architectural alternatives](docs/background/architectural-alternatives.md) keeps sequential consistency by absence open. Average throughput ratio **ρ** cannot establish zero-wait service: grants `[2, 0]` with peak demand one operation/cycle give ρ = 1 but a second-phase arrival waits. Require a per-phase proof or interval service bound under actual static issue constraints, covering every permitted arrival, bank conflict, write occupancy, refresh slot and residual pipeline operation on both classes. Compare completion/visibility order, WCET, switch drain, area and power. Retain the TSO buffer and `Ztso` until this predicate and the full deletion checklist pass.

   Re-evaluate when R-15-108 issue/memory-issue widths, R-11-017 schedule, R-15-228 grants and R-15-247m qualified occupancy/timing exist; missing inputs leave it open. A schedule may restrict arrivals only if emitted code is checked against that restriction. R-15-218/R-15-220 own drain cost, R-17-041 its unmeasured magnitude, Q22e the bounded comparison, and datapath/refinement owners any selected implementation.
2. **Product floor.** R-18-004a's seven-active-workload general-purpose laptop floor (item `(vii)` retired; no mandatory resident LLM floor, optional local LLMs supplied via Taalas-style plug-and-play `R-04-010b` modules or optional `R-12-085` software with ternary quantization recommended) and R-18-004b's per-class capacity/bandwidth/area comparisons (`>= 4 GB` bulk RAM and larger targets grounded in general-purpose computing headroom) are hard constraints under R-15-109a. The elastic desktop pool counts in second-class demand. R-18-004d fixes demonstrations before candidates are known. The five comparisons include area fit against core count/issue width on R-15-108a's fixed planar area and both bandwidth floors against class bank counts. R-15-162/R-15-163/R-18-004 retain costs; R-17-053b lists forfeits.
3. **Masked datapath order and width.** Select sharing order *d* and width (R-15-108) for R-05-004a's dedicated parametric-order HPC datapath; R-05-070 rejects secret operands on R-15-055 vector crypto. Order and nonlinear gates/cycle set DRBG expansion rate (R-15-241) and the crypto [slot budget](docs/spec.md#11-updates); width sets the per-extent AEAD (R-10-022) and link-encryption (R-12-039) ceiling. Search both with expander area/power, carrying R-17-058d ineffective-fault redundancy in every candidate. Narrower width worsens R-17-058a's per-share-noise residual.
4. **Per-class capacity split.** R-18-004b fixes general-purpose payload floors (more RAM is strictly better for concurrent desktop multitasking, builds, graphics, and media, with no mandatory resident LLM) with ECC/tags additional, each class's exclusivity bound (R-15-172), demand from resident bytes in R-15-247s's two lists, and second-class M-island/aggregate bandwidth targets. R-15-247p bank counts must meet these floors; M0.17 bandwidth is an objective above them. M1.9 still determines which regions need cycle-critical placement; floors alone do not.

---

## 2. Root of Trust (Sail scalar RV64+CHERI core + Coq firmware)

The only management processor is an on-die OpenTitan-class RoT. It uses a
scalar RV64IM+CHERI core with the main die's purecap format to mint and
measure capabilities and address multi-GiB memory directly.
[Boot design](docs/spec.md#9-boot--root-of-trust) · [Hardware design](docs/spec.md#15-hardware-platform)

- **Model.** Derive the scalar core from `sail-cheri-riscv`. Use OpenTitan and Ibex as functional and RTL references and CHERIoT-Ibex (Sonata) as the capability-core precedent. Model OTP/key storage, a seeded-PRNG TRNG, monotonic counters and the windowed watchdog as Sail MMIO devices.
- **Firmware.** Specify measured boot, sealing/unsealing, quotes and anti-rollback in Gallina. Lower through heap-free CompCert-C and the shared CHERI-CompCert backend. Use the crypto core's PQ signatures. The ROM measures and verifies the RoT runtime, which verifies and measures M-mode firmware before releasing the main die. [Crypto](#4-verified-crypto-core-coq) · [Boot roster](docs/implementation/contracts/boot-roster.md#1-order-and-scope)

---

## 3. M-mode firmware (Coq)

M-mode firmware is the main die's first image. Derive partition-bounded root
capabilities and read-execute-only kernel and firmware text capabilities. Launch
one kernel per core under CHERI enforcement. The kernel handles traps from
then on. [Kernel design](docs/spec.md#7-kernel) · [Hardware design](docs/spec.md#15-hardware-platform) · [W^X](docs/spec.md#14-userland)

Author the Gallina specification. Use OpenSBI as a functional checklist for
initial capabilities and handoff. Lower through heap-free CompCert-C and
CHERI-CompCert. [Shared lowering routes](#0-the-discipline-two-languages-two-golden-models)

---

## 4. Verified crypto core (Coq)

Provides boot verification, attestation, sealing and storage AEAD ([§6](docs/spec.md#6-trusted-computing-base-exhaustive), item 2; [§10](docs/spec.md#10-storage--state)). Production uses verified C through CHERI-CompCert, including field arithmetic, on-artifact constant-time/masking proofs, *d*-probing/composition theorems (R-05-004a, R-15-053a) and SSProve/FCF reductions ([§5](docs/spec.md#5-languages--verification)). CryptOpt is deleted by that section's rule. Bring-up is a Gallina functional reference without CT, masking or reduction guarantees.

- **Toolchain:** GC-free CompCert-C through CHERI-CompCert (or GC-free extraction), retaining the production field-arithmetic route; on-artifact CT verification is deferred ([§5](docs/spec.md#5-languages--verification)).
- **Start from:** Coq-native **Fiat-Crypto** for classical fields; Gallina references for ML-KEM/ML-DSA, SHA-2/3 and AES-GCM/ChaCha20-Poly1305. Use FIPS 203/204/205 vectors and installed OpenSSL's behavior as the oracle for ML-KEM-1024/ML-DSA-87. The pinned `HACL*` and libjade sources remain unqualified as comparators.
  No `F*`/Z3 dependency enters the golden model; correctness testing precedes reduction/CT proofs.
- **Plan:** expose hash, AEAD seal/open, ML-KEM encaps/decaps, ML-DSA sign/verify and a RoT-TRNG-seeded DRBG. Run known-answer tests through Wasm. Consumers are the [RoT](#2-root-of-trust-sail-scalar-rv64cheri-core--coq-firmware), [object system](#6-ostree-style-object-system--update-transactor-coq) and [filesystem](#7-filesystem-coq).
- **Masked end-state:** R-05-004a's dedicated parametric-order *d* datapath, separate from the eight-lane VLEN=4096 vector crypto units. Start with HPC lineage (SMAesH, COMPRESS, OpenTitan first-order DOM AES/KMAC and stream-cipher randomness expansion). Use untrusted SILVER exact gadget checks, PROLEAD composed statistical checks, MATCHI composition and Coco-class execution-aware netlist verification (R-15-053a), plus VERICA/FIVER-class combined verification for R-17-058d ineffective-fault protection, selected with masking.

  Required artifacts are the Coq probing model, composition theorems and R-17-058d reduction. The [proof inventory](docs/assurance/proof-reuse/crypto.md) qualifies no complete compatible source: the Lean arithmetic source proves a cardinality statement still needing probability/order/leakage correspondence; EasyCrypt gadget proofs inform the Boolean half; combined reduction has no qualified reusable source. Post-M10 cells price these distinct source-qualification and mathematical obligations; cross-prover reuse exceeds transcription. The DRBG's computational security is a named assumption in R-05-004a's expansion role, and ML-DSA uses hedged signing on that path.

---

## 5. Kernel (Coq)

Each core runs a seL4-inspired kernel with endpoint and notification IPC,
partition contexts, a static cyclic executive, and CHERIoT-lineage switch,
seal and interrupt sentries. Revocation uses CHERI epochs, load filters and
a kernel-owned grant table. The single address space omits MMU/VSpace/page
tables, untyped memory, capability spaces, derivation trees and MCS scheduling
contexts. [Kernel design](docs/spec.md#7-kernel) · [Authority model](docs/spec.md#8-authority-model) · [Sentries](docs/spec.md#15-hardware-platform)

1. Under M4.1a, author the Gallina specification from this repository's design. Use surviving seL4 object and non-interference concepts and compare CHERI lifetime semantics with CheriOS reservations and CHERIoT revocation. Select R-08-007's incremental preemptible revocation. The local specification and review supply assurance under this repository's licence. [Design lineage](docs/background/inspirations.md)
2. In the host Wasm oracle, exercise creation, derivation, revocation, IPC round trips and slot overruns.
3. Under M4.1b, author heap-free CompCert-C. CHERI-seL4/CHERI-Microkit's GPL-2.0-only kernel precludes incorporation into the Apache-2.0 composition. Compile through CHERI-CompCert from first boot. Run one sequential instance per emulated core with disjoint state and partition-bounded roots under CHERI enforcement. [Backend prerequisite](#the-target-execution-prerequisite-a-functional-cheri-compcert-backend)
4. During hardening, check purecap CHERI-C functional refinement against Gallina with VST/Iris before composing multikernel non-interference. [Verification route](docs/spec.md#5-languages--verification) · [Authority model](docs/spec.md#8-authority-model)

---

## 6. OSTree-style object system + update transactor (Coq)

Specify an OSTree-style content-addressed Merkle DAG and atomic A/B update
transactor in Gallina. Verify each read against the boot-attested signed root.
Stage, verify and switch generations, falling back on health failure. Seal the
anti-rollback floor to the RoT counter. [Storage](docs/spec.md#10-storage--state) · [Boot](docs/spec.md#9-boot--root-of-trust) · [Updates](docs/spec.md#11-updates)

Use the crypto core for hashing and signatures and share L0/L1 with the
filesystem. Use VST/Iris and lower GC-free CompCert-C through CHERI-CompCert.
Bring-up validates hashes and signatures pending device proof-checked admission.
[Crypto](#4-verified-crypto-core-coq) · [Filesystem](#7-filesystem-coq) · [Admission checkers](#9-admission-checkers-cheri-tal-type-checker--coqmetacoq-proof-kernel)

---

## 7. Filesystem (Coq)

The [four-layer stack](docs/spec.md#10-storage--state) composes Gallina modules for L0 journal, L1 CoW B-tree index, L2 filesystem semantics and L3 confidentiality. Bring-up retains production's GC-free CompCert-C shape, using Wasm differentials while deferring full VST/Iris refinement proofs and completing the CompCert-C/VST re-homing.

- **Toolchain:** GC-free CompCert-C (VST/Iris) through CHERI-CompCert, against a modeled block device ([§10](docs/spec.md#10-storage--state)).
- **Start from:** Coq-native **RefFS** for L2 concurrent linearizability/liveness (MoLi), **SFSCQ/DiskSec** for L3 data non-interference. [RefFS's OSDI 2024 paper](https://www.usenix.org/system/files/osdi24-zou.pdf) excludes crash safety and leaves mechanized MoLi soundness open; crash refinement needs (S)FSCQ/Perennial lineage and a separate composition proof. The [reuse inventory](docs/assurance/proof-reuse/systems.md) records editions and transfer limits.

  Re-express Dafny **VeriBetrFS**'s B^ε-tree as L1 Gallina and **Perennial/GoJournal**'s journal design as L0 Gallina (its proof is Coq, code Go via Goose). Read the selected Perennial crash weakest preconditions, recovery/refinement lemmas and record transfer to this crash model before duplicating machinery. Goose's trusted translation/Go model supplies no Gallina/source or CHERI connection; add no Go runtime or second authoritative semantics. Use [crypto](#4-verified-crypto-core-coq) for per-extent AEAD.
- **Plan:** compose L0 journal, parametric L1 CoW B-tree instantiated per object class, L2 typed keys/snapshot-version-in-key/RefFS semantics, and L3 per-domain AEAD/non-interference. Exercise Wasm over an in-memory disk; lower GC-free through CompCert-C/VST and CHERI-CompCert to purecap on the emulator's modeled block device.

  Use the same L1 for metadata and secondary-index keys and one L0 transaction
  for objects, metadata and indexes. Derive bounded live-query deltas from
  committed typed-key changes. Test confidentiality-domain and namespace-capability
  scope, crash atomicity, ordered delivery and rescan on overflow. Build the
  [system-integrity/transactor store](#6-ostree-style-object-system--update-transactor-coq)
  before the [Bcachefs-inspired user-data instance](docs/background/inspirations.md#bcachefs-and-the-mutable-filesystem)
  on the same codebase ([§10](docs/spec.md#10-storage--state)).

  Carry the [typed device recovery cases](components/storage/README.md#typed-device-layout-and-codec)
  into M5.3d's installed storage campaign, including successful device reads
  that return the other volume's ciphertext. The safe Rust availability
  workstream owns replication, erasure coding, tiering, copygc and the FTL.
  Its qualification covers [journal copies, stripe repair and writeback](docs/implementation/storage-recovery-policy.md#correction-below-authenticated-recovery)
  as well as [repair placement and stale repairs](docs/implementation/storage-recovery-policy.md#repair-placement-and-stale-repairs),
  [physical space through retirement](docs/implementation/storage-recovery-policy.md#physical-space-through-retirement)
  and [scrub and space recovery under load](docs/implementation/storage-recovery-policy.md#scrub-and-space-recovery-under-load).

---

## 8. Init system: the static supervision tree (Lustre via Vélus)

Init is the first kernel process. It reads the compiled, typed, signed
generation graph, starts its units in grant order and handles crash detection,
backoff, restart and capability re-grant. It has no ambient authority.
[System servers](docs/spec.md#12-system-servers-contained-outside-the-tcb) · [Reliability](docs/spec.md#16-reliability)

Author the synchronous control plane in Lustre for structural WCET,
determinism and causality. Use systemd's declarative units and Erlang/OTP's
static restart tree as references. Compile via verified Vélus to Clight and
through CHERI-CompCert, with static nodes. Use a Gallina Wasm oracle. Init
consumes object-store configuration and kernel capability operations.
[Verification route](docs/spec.md#5-languages--verification) · [Object system](#6-ostree-style-object-system--update-transactor-coq) · [Kernel](#5-kernel-coq)

---

## 9. Admission checkers (CHERI-TAL type-checker ⋈ Coq/MetaCoq proof kernel)

Two stratified checkers serve [§5](docs/spec.md#5-languages--verification), [§6](docs/spec.md#6-trusted-computing-base-exhaustive) and [§13](docs/spec.md#13-packaging--supply-chain):

- The decidable **CHERI-TAL checker**, order-10³ lines, validates every installed binary's typing derivation against spec/Sail versions: Tier-2 memory safety, CFI, no-codegen and ABI/type conformance.
- The larger **CIC kernel** (MetaCoq lineage) validates every binary's artifact-local source-correspondence theorem, plus deep Tier-0/hyperproperty proofs, predominantly over the base-image TCB at release: refinement, non-interference, crypto reduction, filesystem, and residual unstructured CT/WCET. Structured CT/WCET are CHERI-TAL type properties ([§5](docs/spec.md#5-languages--verification)).

Their golden models are essentially their production forms.

- **Language:** Gallina proof-term/type-derivation checkers. Prove CHERI-TAL's well-typed ⇒ Sail-safe metatheorem once in Coq, following foundational TAL/RustBelt/WasmCert-Coq.
- **Toolchain:** **VST-refined CompCert-C → CHERI-CompCert** for both, as for [kernel](#5-kernel-coq) and [storage](#6-ostree-style-object-system--update-transactor-coq)/[filesystem](#7-filesystem-coq). Nothing re-checks their binaries, so [unverified MetaCoq→Rust and Rust→CHERI](#0-the-discipline-two-languages-two-golden-models) are inadmissible. Use explicit-memory arenas (check one proof, wipe the arena) covered by VST; no GC or unverified extraction.

  Keep CertiRocq's [Gallina-to-C pipeline theorem](docs/assurance/proof-reuse/languages.md#certirocq-verified-gallina-compiler-components) as a host reference. M6.2b-ii can reuse the decomposition of source evaluation, compilation and runtime obligations. A fallback through VeriFFI and CertiGC would need a separately priced proof for the actual foreign calls, collector, exhaustion behavior and purecap backend. The selected device route uses a wiped arena and has no Rocq-to-C runtime boundary.
- **Start from** the [MetaRocq PCUIC judgment and open premises](docs/assurance/cic-checker-qualification.md#partial-checker-proof-obligations) for CIC. For CHERI-TAL, adapt foundational TAL, RustBelt and WasmCert-Coq proof methods to the CHERI-RISC-V temporal-safety and typed-control-flow obligations. [Typed assembly language](docs/languages/typed-assembly-language.md) · [Production admission](#production-admission-foundations)

  Build on Coq/Iris **Cerise** capability-machine universal contracts ([§13](docs/spec.md#13-packaging--supply-chain)), **Cerisier** attestation and **StkTokens** affine/linear stacks. **Katamaran** can discharge per-instruction separation contracts over μSail; R-13-016 still owes translation from the pinned Sail model.
- **Plan:** refine CIC against MetaCoq and CHERI-TAL against its soundness metatheorem to CompCert-C, then compile through CHERI-CompCert. Each package carries its hash-named exact source closure and correspondence through assembly, linking and image construction. Bring-up packages are reference components with thin/stubbed proof objects and derivations until Tier-0/1/2 proofs arrive; real evidence hardens their role in place.

  **Checker binaries are the bootstrap root** ([§6](docs/spec.md#6-trusted-computing-base-exhaustive), item 6). They rely on reproducible build, DDC and RoT measured boot; no package certificate admits the admitters themselves.

---

## 10. Emulating the hardware: reference execution and RTL comparison

Sail is the bring-up reference. M7.1 measures composed boot against S4's throughput budget. [Retired QEMU path and reopening criterion](docs/implementation/completion-log.md#m2--fast-emulator-struck)

- **Logic:** prove/check Gallina with generated campaigns. Reuse executable component oracles, staging new ones only at their consuming tasks; host logic needs no target compiler.
- **Target** Compile GC-free through the accepted purecap backend and M1.4′ assembler/composer. During bring-up, execution campaigns use the Sail emulator. Reuse a [validated model snapshot](tools/ci/README.md#hosted-model-snapshots) with matching inputs where the consumer accepts its receipt. M3.5 owns measured boot, M4.4 one kernel, M5.3 storage/block device, and M7.1 their userland-spine composition. Implement the roster's devices against reviewed contracts.
- **RTL** R2 connects curated scalar RTL to RVFI-DII. R3 consumes M7.1's image and console and event digests, then applies the [routine boot handoff](#routine-boot-handoff-to-rtl) at the accepted observation scope.
- **Tests/evidence:** the [differential corpus/trace schema](docs/assurance/differential-corpus.md) owns membership and record meanings. Reuse `run.py model corpus`, `run.py testrig`, `oracle` and `seed`; generate oracle-backed cases and retain minimized disagreements. Component, target and RTL checks share inputs without sharing verdicts.
- **Staging:** current Sail compositions have one hart; M4.4 accepts one instance, R2 multi-instance checks. Two-class memory/M0.16 sequencing are modeled interfaces, with physical evidence at R5/M9a. Scalar bring-up precedes M10 V/M/FEC and their measured-need gates. Neither multicore Sail harness nor deferred applications block M8a.

### Routine boot handoff to RTL

Use the versioned RTL for routine boot tests after R3 boots M7.1's image with
matching console and event digests under the selected trap convention. Stay
within the accepted observation scope. Bind each replay to the RTL,
configuration and image, and refresh affected evidence after changes.
[Boot observation contract](docs/implementation/contracts/boot-roster.md#6-the-run-the-event-log-and-the-digests)

Retain Sail for R2 trace comparisons and the independently reviewed R3/M9
boot expectations. At R3 acceptance, assess whether a canonical-Rocq-term
runner could supply the same corpus and boot observations at lower cost.
Qualify any replacement against those observations and refusal controls.
Generate expectations independently of the RTL under test.

---

## 11. Building an FPGA from it all

The Sail golden model needs RTL for FPGA execution. The [two-language/semantic-anchor budget](docs/spec.md#5-languages--verification) supports three routes ([§15](docs/spec.md#15-hardware-platform)): formal-HDL refinement for new blocks, Sail-SV/commercial FEV for imported cores, and differential bring-up before closing Coq refinement ([§18](docs/spec.md#18-realization)).

- **(a) Author new blocks in Kôika/Kami.** Use Coq hardware DSLs for capability/tag DMA fabric, TDM NoC and fixed-function sequencers, proving refinement to Sail. PipelineGen and Sail → Kôika/Kami generation are scaffolding, not the design of record. Erbsen et al. (PLDI 2021, Bedrock2 + Kami) supplies an end-to-end software/hardware example. Each local theorem must name its endpoint and bind exact emitted SystemVerilog/synthesis inputs; an unverified emitter needs checked correspondence or an explicit evidence-tier seam. Q22d qualifies this boundary before M10 claims refinement.

  The interaction-tree line offers a second reference: Rocq RISC-V semantics with compiler-IR equivalence and a Kôika ALU validated against R-type integer operations, joined by bisimulation/refinement. Its three case studies supply no end-to-end theorem and change neither the closing proof nor licence choice.

  **Kami (`MIT`) is the default.** Kôika carries bare LGPL-2.1 terms without a per-file `LGPL-2.1-only`/`LGPL-2.1-or-later` election. Coq library imports may attach reciprocity to authored design, so a per-block Kôika election must identify the property Kami cannot supply, accept the stricter current LGPL-2.1 reading, and separate library-importing code from other code. Without all three, use Kami. This decision is due when route (a) opens, after co-simulation. If HoldFast adoption expands beyond its pilot, lowering measured pure-synchronous HoldFast hot paths (packet validators, copy-once codecs, protocol sequencers) to Kami fixed-function core-issued units follows route (a) with in-prover absence discharge (`R-15-102`) while keeping the base core RV64+CHERI; no work or speedup is commissioned until a measured bottleneck opens it ([HoldFast acceleration disposition](docs/background/architectural-alternatives.md#jop-and-holdfast-monoculture-hardware-acceleration-decline-a-holdfast-isa-keep-acceleration-inside-rv64cheri-spatial-sram-and-kami-fixed-function-units)).
- **(b) Qualify imported cores with Sail-SV + commercial FEV.** Compare CHERI-CVA6 and Ara/Gemmini RTL to Sail's emitted SystemVerilog using a Jasper-class tool, scaling the CHERIoT-Ibex conformance method to application cores. This gives unbounded observational-equivalence evidence while trusting the FEV tool ([§6](docs/spec.md#6-trusted-computing-base-exhaustive), [§15](docs/spec.md#15-hardware-platform)). Defer Coq closure to rebuilt Kôika blocks or a proof over shipped SystemVerilog when foundational Verilog semantics mature.
- **(c) Bring up open cores through differentials.** Use [Sail execution](#10-emulating-the-hardware-reference-execution-and-rtl-comparison) as the oracle for the early FPGA milestone. It requires agreement, without an RTL ⊑ Sail proof. Route (b) later strengthens imported-core evidence; route (a) supplies proven new blocks.

**Open RTL substrates** for route (b), initially exercised through (c), follow [§18](docs/spec.md#18-realization):

- **C-class:** CHERI-CVA6 (Bristol/lowRISC/OpenHW) or Bluespec CHERI-Flute/Piccolo/Toooba (CTSRD), modified for static-only prediction and a TSO store buffer ([§15](docs/spec.md#15-hardware-platform)).
- **V/M/FEC:** PULP Ara, Berkeley Chisel Gemmini and open LDPC/polar cores.
- **RoT:** Ibex/OpenTitan functional references and CHERIoT-Ibex (Sonata) as CHERI-on-Ibex prior art; author scalar RV64+CHERI in the [main-die purecap format](#1-the-processor-the-fusion-soc-sail).

These are synthesizable SystemVerilog/Chisel substrates. lowRISC/Capabilities Limited's **COSMIC** (2025–28) hardens CHERI-CVA6 with OpenTitan IP and targets instruction/ISA conformance, providing application-class evidence toward the [realization constraint](docs/spec.md#18-realization); [inspirations.md](docs/background/inspirations.md) records its scope.

**CHERI Mocha** is COSMIC's CVA6-CHERI/OpenTitan reference SoC for the Genesys 2 FPGA. FreeHold uses the [reviewed development revision](THIRD-PARTY.md#pinned-as-submodules) for its UART and primitive sources.

- [Mocha v0.2.0 (RC-1)](https://github.com/lowRISC/mocha/releases/tag/v0.2.0) shipped on 2026-12-18 with complete top-level interfaces, CHERI debug and an upgrade from RVY 0.9.3 to 0.9.10. Linux boot worked on MVP-2 and is unavailable in RC-1. FreeHold's purecap bring-up uses its own image and scalar core selection.
- **Reusable references:** application datapath; entropy source, KMAC, ROM controller, SPI host and mailbox for RoT/boot; KMAC for SHAKE-heavy PQ crypto; and `sw/device/lib/hal` for verified DMA/MMIO/descriptors.
- **Tag fabric:** the AXI controller carries one tag per 128-bit bus region on user bits, with separate tag memory. Adapt this shape to R-15-203's 64-bit granule, rather than copying parameters. It models the single validity plane; Write-before-Read is a type attribute ([§5](docs/spec.md#5-languages--verification)). This addresses the owed capability/tag fabric ([§17](docs/spec.md#17-residual-risks-the-honest-ceiling)).
- **Counters/keys:** OTP rollback ports inform the [monotonic floor](docs/spec.md#9-boot--root-of-trust). Leave memory-encryption-key ports unused: [§15](docs/spec.md#15-hardware-platform) excludes memory-path keys, cipher and integrity construction, reducing new RTL.
- **Assurance.** Mocha's [stage table](https://github.com/lowRISC/mocha/blob/059035e27d68898b460ed96a055d5c7176648e83/doc/proj/stages.md) records D1/V1 for the core and tag controller and V1 for the top. Its [core review](https://github.com/lowRISC/mocha/blob/059035e27d68898b460ed96a055d5c7176648e83/doc/proj/cva6-cheri.md) uses different revisions for design and TestRIG verification. Route (b) retains this evidence for bring-up. FreeHold still owes the [RTL refinement](docs/spec.md#18-realization).
- **Exclusions:** development debug is gated by RoT lifecycle and fused off in production ([§15](docs/spec.md#15-hardware-platform)); after deleting `Zicntr`/`Zihpm`, its trace is the sole development cycle-measurement path. Do not adopt CHERI-Linux or a Linux-personality shim ([§14](docs/spec.md#14-userland)). Mocha chooses an application core for enclave MMU support, whereas this profile deletes the MMU (`satp` Bare, [§15](docs/spec.md#15-hardware-platform)); curate that path away, without transferring its conformance evidence to hardware outside its scope.

**Purecap staging.** Existing CHERI RV64 soft cores and the [functional compiler prerequisite](#0-the-discipline-two-languages-two-golden-models) let C-class FPGA bring-up boot the purecap golden-model images from the start. The new [RTL/Sail work](docs/spec.md#18-realization) is capability-aware Ara/Gemmini vector/matrix memory operations with per-element checks. CHERI-RVV supplies design prior art: capability references for all vector memory instructions, one amortized bounds check for elements inside a known range and unchanged legacy vector code compiling purecap. It is an ISAv8 proposal, not a frozen-dialect implementation of either core. Amortized versus per-element checks remain a magnitude question for R-15-085a's vector-memory rows and R-17-041. Fabricating a shipping CHERI ASIC is a later [silicon gate](docs/spec.md#18-realization), separate from emulation/FPGA.

**RTL profile curation.** The [frozen profile](docs/hardware/isa-profile.md) owns required behavior; the [absence contract](docs/hardware/absence-contract.md) owns forbidden structures and elaborated-netlist evidence. Record state enumeration and synthesis-configuration provenance at first elaboration, when disabling parameters are chosen. Most curation removes hardware. Capability width instead requires datapath re-parameterization: the imported CVA6-CHERI datapath uses 128-bit capabilities, while the [frozen format](docs/hardware/isa-profile.md#41-the-capability-format) is 64+1 bits. Sail owns that format; generated vectors and the existing trace rig check RTL directly, without an intervening QEMU implementation.

**M8b's co-simulation artifact** ([§12](#12-build-order-milestones-and-execution-state)) is a versioned, lint-clean, elaborated SoC top: curated scalar C-class, tag fabric and R1c-ii's composed-image devices, authored sources/pinned imports, synthesis provenance and first-elaboration absence evidence. Under Verilator, its capability-widened `rvfi` trace must agree with Sail over the shared corpus, using CVA6's `rvfi`/tracer port, and M7.1's purecap image must boot with matching console/event digests ([§10](#10-emulating-the-hardware-reference-execution-and-rtl-comparison)). Guest tooling supplies these checks; Host CI does not. Later board synthesis/execution checks fit, timing closure and the same corpus.

Co-simulation exercises **both static memory latencies** and bank-staggered maintenance ([§15](docs/spec.md#15-hardware-platform), R-15-247): bulk accesses return at the second constant; mode transitions use the [§12](docs/spec.md#12-system-servers-contained-outside-the-tcb) discharge/refresh sequencer, reading fail-stop completion once after fixed dwell. The FPGA has no oxide deck, so it models these constants. R5 must measure them on a repaired macro under R-15-247m; this gate establishes interface/sequencing evidence, not physical-device qualification.

**Synthesis order:** synthesize the artifact that passed co-simulation, targeting a large UltraScale+/Versal-class FPGA or an open board with sufficient capacity. Bring up **C scalar → V → M → FEC → NoC → islands**, differentially checking each class against Sail; scalar boots the same [firmware/kernel/init](#10-emulating-the-hardware-reference-execution-and-rtl-comparison). The authored RoT follows R1c's route-(a) decision and separate hardening scope, outside the M8b roster. Additional classes require reviewed entry conditions.

The [ZINC experiments](docs/background/inspirations.md#zinc-fpga) inform two earlier checks.
R2 compares a [capability round trip](docs/assurance/rtl-cosimulation-harness.md#first-capability-comparison)
through actual fetch as soon as the scalar path works. M9 can [rehearse the board flow](docs/hardware/fpga-bring-up.md)
on available blocks while R3 prepares the composed boot. M8b has no board dependency.

**Deferred hardening:** R2's riscv-formal/rvfi BMC smoke is required before co-simulation acceptance. Imported-core Sail-SV/commercial FEV, Isla obligations and authored-block Kami/Kôika RTL ⊑ Sail proofs follow the FPGA milestone, still targeting Sail ([§15](docs/spec.md#15-hardware-platform), [§18](docs/spec.md#18-realization)).

---

## 12. Build order, milestones, and execution state

Milestones group deliverables and evidence. Start authoring with named inputs and a landed acceptance predicate. Integrate against the artifacts the item consumes. The software MVP closes at **M8a**, and the scalar RTL co-simulation MVP closes at **M8b**. Shared decisions and instruments (S) and assessments (Q) gate their explicit consumers. Early Q items address the product critique, and later items compare requirements with external evidence. [Product critique](docs/background/critique.md#the-two-theses)

Build scalar first. Add V/M/FEC datapaths last (M10) when measurements justify them. Use R-15-007d's frozen capability width for immutable images and sealed blobs. R-15-007's conditional RVY review can amend width or format before freeze. A later break requires an approved invalidation or reprovisioning transition.

Review each crown jewel independently under R-05-150 as soon as it becomes `authored`, at the edition its proofs consume.

Read each upstream's own license before incorporating it. An inspection pin grants no incorporation terms. Each item records the terms covering vendoring or translation. M1.1a, M6.0a and M4.1a decide the non-permissive compiler, control-plane compiler and shipped kernel specification. Incompatible terms may require discarding prior work. [Upstream decisions](THIRD-PARTY.md) · [Repository licenses](COPYRIGHT.md)

Pinned Wasm guest semantics (row 25, R-14-013b) gates first-release same-session apps. WasmCert/Iris-Wasm still needs binary parsing, concrete numeric/SIMD and array operations, dependency compatibility and host-confinement correspondence. Q34g prices U-15 curation, the U-16 pin, interpreter and both theorems. Source selection and subset review carry no completion credit. M1's host CertiCoq → Wasm oracle serves build-farm comparisons and supplies no device claim under R-05-085. [Wasm qualification scope](docs/assurance/proof-reuse/parsers.md#wasmcert-coq-type-safety-and-interpreter-refinement-with-concrete-boundaries)

Scope and price the outstanding crown-jewel work against the register. These obligations cover NoC/island isolation (8), attested bank/island binding (9), wire formats and Narcissus descriptors (10), OPP/mode schedules (11), reset/power sequences (12), calibration schema (13), timing-model latencies (15) and verified HAL contracts (18). Q3c authored the protected-sequence model (24). Independent R-05-150 review still gates release, and detection theorems and countermeasure construction stay outside Q3c's estimate. Row 2 has security-policy candidates. Runtime timing release, concrete composition/strategy bindings and independent review remain open, including CJ-SECOMP and B-07/P-1. [Crown jewels](docs/assurance/crown-jewels.md) · [Fault model](docs/hardware/protected-sequence-fault-model.md) · [Policy model](docs/assurance/security-policy-model.md) · [Policy proof](proofs/SecurityPolicyModel.v)

R-15-108's DSE is deferred and unpriced, like route (a)'s closing refinement. It still owes M0.8a's `frozen` flag, M0.8c's scratchpad size, M0.13's six rows, M0.15's comparison arm, M0.17's six symbols, M6.8's bank grant and R1c's per-class pipeline depth. Component `frozen` and `qualified` flags are insufficient to close it. [Processor DSE](#1-the-processor-the-fusion-soc-sail)

Radio rows 19–22 fall outside this milestone clock. The 802.11 MLME (21) belongs to the first-release roster (R-18-004), and rows 19, 20 and 22 belong to the handset (R-02-003b). R-12-043e requires a tracked licensed artifact and formal-to-formal review for each model. U-18 starts with the selected Bluetooth pairing source. Rows 19–21 still need admissible sources for transcription. Scope the remaining procedures, timers, models and implementation correspondence separately. [Radio source decision](docs/assurance/proof-reuse/protocols.md#radio-source-selection) · [Unassigned proof map](docs/assurance/unassigned-proof-map.md)

For the first-release MLME, join the [saved Wi-Fi credential policy](docs/spec.md#r-12-044a) to the actual key owner, holder controls and sealed store. Replay [VioletOS's timeout regression](https://github.com/Immortal-Protocols/VioletOS/blob/9dd12980b26fe04e2988a78fe897cfa14e92ebfc/docs/wifi-reliability-rfc.md#L68-L85) and R-12-044a's association, retry and restart cases through that interface. Cut power on both sides of the seal and replay delayed success after forget. Check the recovered binding and the next authenticated connection independently. Price this with row 21. The [storage fixture](components/storage/test/wifi_binding.c) uses scripted association evidence. The installed test needs the actual authenticated result.

### Checklist conventions

* **Keep task IDs permanent.** Unchecked work is open, checked work is accepted at its stated boundary and struck work keeps its disposition.
* **Land the acceptance predicate before implementation.** Name the artifact, test and write boundary in the task cell. If an input is missing, record the refusal and its owner. [Acceptance-predicate decision](docs/implementation/completion-log.md#s18-author-the-acceptance-predicates-five-open-items-owe)
* **Name what the evidence accepts.** For implementation or measurement, require executable or measured evidence at the claimed boundary. For a specification, name the remaining implementation owner and predicate. Report the measured result, counting predicate and revision. Repeat standing counts only where they change. Count proof constants in the item's file (F-208). [Proofs](proofs/)
* **Archive accepted and struck items.** Keep one completion-log entry with the exact label, estimate cell, result, decisive validation and provenance, material limits, findings and tier. If the item stays here, keep its header and cell, one figure-free result line and the log link. Open notes stay here. K-82 checks correspondence and findings, K-84 the tier, K-113 the summary and own-entry link, and K-12 link resolution. [Completion log](docs/implementation/completion-log.md)
* **Use one estimate cell per priced item.** Open `· 6 h, range 4–8 · X` uses the range midpoint. Completed `· 1.9 h actual` records the measured time. Default to attended session hours. Reprice splits, leave parents with priced children unpriced and keep shares out of item cells. Generate totals, shares, ranges and progress with `tools/check.py --fix`. Every open priced leaf needs a disposition, including conditional and unfunded work. [Work-order data](docs/implementation/work-order.json)
* **Retain the last estimate when actual timing is irrecoverable.** Write `· 6 h retained estimate, actual n/a`. Preserve the original range, accepted evidence and missing intervals in the log. Require Tier A and the original technical gates. Keep both calibration columns `n/a` for retained checklist entries and omit unmeasured archive rows where appropriate (K-96). Completed scope adds actuals and retained weights. Count the two separately.
* **Price remaining proof work.** Name reused sources and the acquisition, qualification, adaptation, representation, assumptions, implementation and integration still owed. Preserve completed actuals and existing reuse discounts. Assign and price missing mandatory foundations before dependent implementation. [Proof-reuse inventory](docs/assurance/proof-reuse.md)
* **Classify by decision authority.** `I` is repository authority. `X` is external authority, uses the attended `X-authored` pool and needs an upper endpoint at least twice its lower (K-86). I has no span floor. Preserve historical pools and earliest estimates. [Estimate and schedule basis](#estimate-and-schedule-basis)
* **Keep execution clocks separate.** Attended actuals sum attended intervals. `agent-parallel` actuals sum agent-session wall time for authoring, checking and repair. Fit them separately. Unmeasured items keep the mode label and supply no actual. Both modes use the same gates and tiers. [Parallel calibration](#the-agent-parallel-series)
* **Stage Wasm oracles at their consumers.** Gallina authoring requires the reviewed contract, proof environment and applicable checks. Consumers own compilation and image staging. M1.5 demonstrates the Wasm oracle and M4.3 stages IPC. `Wasm-parallel` is a legacy completion label.
* **Reuse evidence for identical inputs.** Keep item-specific semantic reviews and campaigns. Use `proofs status` to check source and output freshness without reprobes. Proof acceptance follows the hosted handoff. [Proof evidence](tools/README.md#current-evidence-and-generated-documentation)
* **Use Tier A for full attended review.** It covers register, profile, crown-jewel, absence and coverage edits, changed co-reads, new normative claims and decisions. Tier B spot-reads findings when the checker passes, every mutant is killed, the ledger is unchanged, every new fact has a holder and Tier A is unnecessary.
* **Declare the landing tier in the log.** Use one `Landed: Tier A` or `Landed: Tier B under` line. Bold each Tier-B holder rule and use plain IDs in discussion (K-84). Review the holders' adequacy. Preserve historical declarations, including retired rules. If history has no tier, say so in the archive. [Rule registry](tools/check-rules.md)
* **Generate cases where an oracle exists.** Review hand-written cases as findings when generation suffices. Give each fact one owner and generate cross-artifact restatements from it.
* **Specify each dispatched leaf's handoff.** Name **Start** (exact artifact or contract), **Owns** (deliverable and write boundary), **Check** (predicate or focused command), **Join** (producer outputs) and **Execute** (reuse, split or early rejection). Cite existing task details. Include M1.2e's representation and slot-plan inputs. Later milestones stay at deliverable level until entry. Review note coverage. Use fixtures for local checks and actual producers at joins. [Sequencing](#sequencing)
* **Split by independently checkable output.** Land shared types, schemas and calling conventions before consumers edit separate modules. Preserve every parent acceptance clause, reprice the children and leave their parent unpriced.
* **Apply each gate to its named consumers.** Start independent contracts, host logic and harnesses when inputs hold. Preserve the roster, scope cut and scalar-first measured-need datapaths. Final freezes and measurements require complete inputs and corpora.
* **Isolate fan-out and reserve capacity.** Assign each worker a verified checkout and its own outputs. Reserve review, CPU and mutable toolchain capacity. Document, provenance and checker work can proceed without a model build. [Worktree ownership](AGENTS.md#worktree-isolation-and-ownership) · [Isolation procedure](tools/README.md#worktree-isolation-during-fan-out)
* **Give the integrator shared files and checks.** Workers return commits, tested inputs, drift, focused verdicts, findings and deferred checks. The integrator reconciles the plan, log, arithmetic and registrations. Reserve Tier A and prioritize work that releases consumers or repairs M8a. A red checker baseline supplies no mutation verdict. The user owns publication and hosted acceptance. [Check scheduling](tools/README.md#check-scheduling-during-fan-out) · [Validation handoff](AGENTS.md#tool-execution-and-validation)

### Current summary

M4.4b-i and M7.1e have passing joint target evidence for the finite scalar composition: normal restart, stale-grant refusal and incomplete-completion refusal. The completion log binds the final receipt to the accepted source and model inputs; full roster boot remains open.

These figures cover the priced reference-build, assessment and named hardening backlog, including unfunded options. They neither commission every option nor fully cost the end-to-end proof program: compiler/security preservation, native refinement/admission, binary constant-time, WCET, storage crash/concurrency/liveness composition and RTL-to-Sail proofs remain incompletely priced. Fabrication, laboratory calendar and additional qualification campaigns also lie outside these cells; existing hardware items retain their measured-device/laboratory boundaries. [Proof proposals](#proof-and-specification-proposals) and [mandatory unpriced work](#mandatory-work-outside-the-priced-total), traced through [the proof map](docs/assurance/unassigned-proof-map.md), enter the sums only when priced. Missing prices never imply zero. Actuals, retained weights and execution clocks follow the conventions above.

* Checklist status and archived estimates supply completion totals. [Sequencing](#sequencing) owns the work order, and [the completion log](docs/implementation/completion-log.md) owns landing evidence and archived estimates.

<!-- estimate-summary:start -->
| Measure | Value |
| --- | --- |
| Total estimate midpoint h | 4,868.2 |
| Total estimate range h | 3,374.1–6,362.3 |
| Completed scope h | 1,511.5 |
| Complete by estimate % | 31.0 |
| Remaining h | 3,356.7 |
| Committed remaining h | 1,894.2 |
| Open class I h | 502 |
| Open class X h | 2,854.7 |
| Retained completion estimate h | 888.2 |
| Unmeasured completed items | 90 |
| Calibrated total h | 5,921.6 |
| Committed M8a open h | 46.2 |
| Committed M8b open h | 37.1 |
| Other committed open h | 1,810.9 |
| Conditional open h | 998 |
| Unfunded option open h | 464.5 |
| Committed M8a open class X h | 11.5 |
| Committed M8a open range h | 29.6–62.8 |
<!-- estimate-summary:end -->

Item cells and [calibration records](#calibration-record) generate this summary. Completed scope includes retained estimates with unavailable actuals. The calibrated total uses [attended authority-pool ratios](#estimate-and-schedule-basis), keeping execution clocks separate. **Committed remaining** sums open M8a, M8b and other committed leaves; **Remaining** also includes conditional work and unfunded options. Reclassifying optional work changes commitment, not full backlog effort. Q34j holds optional Wasm work after the minimal workflow checkpoint; unselected optimizations remain uncommissioned.

* **Committed M8a** names only the scalar software roster's required leaves. **Committed M8b** names the parallel RTL deliverables; it consumes the M7 image without acquiring the rest of the software review. **Other committed** covers the remaining priced release and hardening obligations, with their existing delivery boundaries.
* **Conditional** retains a priced trial or connection whose selected input, prerequisite qualification or adoption decision remains open. It does not cancel the required property. **Unfunded option** retains an estimate for an uncommissioned branch; reopening requires its stated admission decision. Deferral changes current priority, not total engineering effort.
* [work-order.json](docs/implementation/work-order.json) owns these explicit, disjoint leaf sets. K-96 refuses an unclassified, multiply assigned, missing or ambiguous leaf. Completed leaves may remain in the owner for dispatch references but contribute no open hours. No broad parent sum or division by agent count is an elapsed critical-path forecast.

### Sequencing

**Start with the first installed member.** Prioritize M7.1a/d's export and
the missing admission inputs that prevent its use. Reserve review and build
capacity before opening independent lanes. The [M8a estimate](#current-summary)
covers integration but excludes mandatory construction in the
[admission handoff](#production-admission-foundations). Scope and price those
gaps alongside the export. Waiting for a finished roster to discover them
would put the proof work behind the entire software build.

#### Parallel work before full roster boot

| Start on | First handoff | What can proceed before final acceptance |
| --- | --- | --- |
| M7.1a/d with the qualified copy product | Export actual installed bytes, activation, entry points, layout and authority wiring together. M7.1d owns the projections and M7.1a owns the image. | Request the C copy service first. Select the smallest complete eligible member for TAL and CIC. M7.1b can bind the projected manifest in parallel. The [HoldFast trial](#holdfast-adoption-decision) needs the admitted copy baseline even if a different member qualifies first. |
| [U-26](#u-26) and the machine logic | Use the [record interface](docs/assurance/encoding-validation.md#proposed-record-interface) to scope the [dependency continuation](#machine-logic-compatibility-continuation), selected agreement and U-08. | Seek one shared checked instruction with Q35k. Q35l and U-26 can consume the rules they need independently of the two Q35d function proofs. |
| Q35o-ii alongside Q35q, then Q35n-ii on the accepted census | Join the hosted emitter and cold support results at Q35p-ii and Q35b-ii. | Prepare the binding controls and strict consumer against one frozen input set. The user owns hosted runs, including all native census work. Keep both qualification verdicts. |
| M5.3d with Q44-ii | Use the same two-instance target campaign for authenticated reads, writer effects, crash cuts and retirement through sweep. | Check lifetime and storage recovery independently. In parallel define the installed reader, filesystem and protected M5.4 transactor boundaries for M7.1c. |
| R1b, R1c-ii-b and R2 | Use the [reviewed memory ports](docs/hardware/core-port-contract.md#memory-request-boundary-inside-the-core) for SRAM, store and load paths, the device top and effect probes. Implement the standalone decoders against [the format decision](#dictionary-decoder). | R3 can prepare image loading. Full curation still needs encoded fetch. Integrated comparison needs real ports, devices, tag wiring, revocation and the R2 corpus and BMC results. |

**Join on artifacts.** M7.1c needs the [first real admission case](docs/implementation/contracts/production-admission.md#first-executable-case-and-acceptance)
before expanding to the roster. After it passes, assign derivations by member
against the same versioned composition. Check each fixed package as it arrives.
Recheck affected packages on drift and run the fresh layout, linkage and
generation checks on the whole set before publishing any successor verdict.
A missing member or failed proof refuses the generation.

**Share the accepted M7.1 image.** M7.2 and M7.3 prepare their observers
together and take separate verdicts from matching captures. R3 compares the
same image on accepted RTL as soon as both inputs exist. Route the measurements
to M8a and the comparison to M8b independently. [MVP gates](#m8m10-and-later)

**Reuse the locally qualified producer for scalar integration.** Q39's sealed compiler pair and staged manifests support focused target work. Q43 demonstrates unchanged complete-tier reuse. Bind the final shared M7.1 capture to the qualified identity. Q39 and Q43 still require Host CI and cold Guest CI verdicts for M8a. [Compiler qualification and restaging](docs/implementation/contained-compiler-port-decisions.md#consumer-qualification-and-restaging-verdict) · [Complete-tier reuse](docs/implementation/contracts/contained-compiler-reuse.md#complete-tier-default-reuse-checkpoint)

**Keep the supply gate on laptop implementation.** [Q10-i](#supply-decision)
rejected the simulation kit as a delivery path. Revisit supply when a provider
offers new process or specimen evidence. Only a credible result releases the
supply dependency for broad Q34f/g/h and Q41a/b work. Prepare their contracts
and independent interfaces while waiting. Keep the M8a and task-specific
gates. The later Q10 product decision needs the resulting workload.

**After M8a, use separate proof teams where review capacity permits.**
The [Wasm engine and producer](#wasm-delivery) can advance together once
their supply and interface gates hold. The [bounded CIC foundation](#cic-delivery)
can use its accepted checkpoint independently of laptop supply. If one
specialist covers both, prioritize the shared definitions, serializer and
refusal cases that let others work independently. Integrate each family into
the same checker or engine as it lands.

**Qualify one real proof consumer before expanding the route.** Close Q35d's two actual cold-path functions with Q35b's strictly compiled canonical term and reviewed machine-logic increments before extending across the kernel. Each shared foundation needs an implementation client, positive/refusal cases and its contracted exact assumption/kernel evidence. Return failed interfaces or missing premises to their owner before dependent expansion; new frameworks and unpriced ports require commissioning. Independent M8a authoring continues. U-23/U-24's memory-sequencer hardware proof remains a separately priced proposal until its source and contract are commissioned.

<a id="dispatch-view"></a>

#### Software dispatch

[Work-order data](docs/implementation/work-order.json) supplies the M8a rows.
An available row permits authoring against its contract. Check the task's
actual inputs before implementation. A blocker clears only on completed
prerequisite leaves, present files and reviewed discharge of explicit unmet
predicates. The last column retains open producer outputs until completion.
Mutual joins can close together. Even `n/a` requires the leaf's own predicate.

<!-- work-order:start -->
| Leaf | Authoring inputs | Open acceptance joins |
| --- | --- | --- |
| U-26-ii | blocked: Q35b-ii; checked R-13-016 agreement and R-13-017 rule for the record instance | n/a |
| Q44-ii | available for authoring | M5.3d-ii-b-ii-b: real authenticated storage owner and two-instance target trace |
| M5.3d-ii-b-ii-b | available for authoring | Q44-ii: resident-read lifetime, writer observations and sweep before reuse on both instances |
| M7.1a-ii | available for authoring | Q39-ii: qualified locked compiler identity for the final shared target capture; Q43-ii: genuine unchanged compiler reuse before repeated final builds; M5.3d-ii-b-ii-b: storage and separate crypto compartment; M7.1b-ii-b: authenticated target supervisor and full-roster lifecycle observations; M7.1c: image-bound admission record; M7.1d-ii-b: typed composition input, recipe membership and package graph |
| M7.1b-ii-b | available for authoring | M7.1d-ii-b: projection-bound immutable manifest in the final image; M7.1a-ii: shared target call, completion and restart observations |
| M7.1c | blocked: U-26-ii; R-18-018(b) executable TAL profile and checker; Q2c artifact-admission producer and checked installed-artifact records; artifact-local CIC consumer with committed environment and bounds; M5.3d/M5.4 installed storage role split; authenticated current-state and successor publication adapters | M7.1d-ii-b: real package graph and projected admission request skeleton; M7.1a-ii: real image and member derivation records |
| M7.1d-ii-b | available for authoring | M7.1a-ii: real member package descriptors and installed layout; M7.1c: checked member derivations and production admission for the final image |
| M7.2 | available for authoring | M7.1a-ii: accepted roster and complete allocation capture |
| M7.3b | available for authoring | M7.1a-ii: accepted roster and complete queue capture |
| M8a | blocked: M7.1a-ii; M7.2; M7.3b | M7.1a-ii: accepted image and corpus verdict; M7.2: allocation-churn verdict; M7.3b: ring-parameter verdict |
<!-- work-order:end -->

#### HoldFast adoption decision

**Keep scalar bring-up independent.** FreeHold supplies machine semantics,
the compiler and installation evidence to the [two trials](#holdfast-and-canonical-machine-evidence).
Neither trial gates M8a. Start source proofs and refusal cases against
reviewed interfaces now. Use the [foundation ledger](docs/hardware/cheri-foundation-map.md#foundation-ownership-ledger)
to check what each proof actually assumes before sharing it.

1. **Qualify the packet validator.** Close the [deployed claims](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#evidence-required-to-accept-the-packet)
   together on one installed image. Check the descriptor authority before
   the first metadata read, the result and destination on every exit, and
   the caller's rights through the returned view and its closure.
2. **Preserve an independent comparison.** Prepare the C copy-service
   baseline in parallel. Before adapting it, freeze the public laws, emission
   rules, qualified producer, admitted image and wiring, workloads, limits and
   benefit thresholds. Run the [held-out trial](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#independent-copy-service-trial)
   after packet acceptance, locked packages, represented-library receipts
   and general lowering are available. Admit the candidate separately.
   A client used to design the interface loses its independence.
3. **Decide where to expand.** Compare authoring, review, diagnostics,
   repair and replay for a contract change, a preserving refactor and a
   private representation change. Match the ABI, backend, placement,
   schedule and inputs. Measure code size, stack, peak storage by memory
   class and qualified cycles for each case. Count setup, adaptation and
   maintenance once under the [accounting rules](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/workflow-contract.md#accounting-and-decision-thresholds).
   Expand bounded copying only if all thresholds pass and conservative
   `NetSaved` is positive. Missing measurements leave the decision open.
   A failed proof rules out integration. A cost miss keeps the existing
   implementation and any independently useful proofs.

For other workloads, require a [supported release](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25bc)
and [independent review of benefit and recurring cost](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/workflow-contract.md#first-release-qualification-and-adoption)
within the workload's frozen limits. Apply the [authoring decision](#where-to-use-holdfast)
per component. Keep estimates until measured reuse removes named work.

**Offline interface checks.** Use the [interface export contract](tools/README.md#offline-holdfast-interface-export)
to test HoldFast clients against local declarations before any adoption decision.
FreeHold owns the export and a read-only comparison of the returned HoldFast
lock and interface report against the same declarations. Require
`run.py test --only test_holdfast_interfaces` to reproduce the package and
mapped definitions, check the JSON byte ranges and refuse invalid or stale
inputs, unsafe paths, redirected origins, missing claims and assumptions.
The [native parser comparison](tools/README.md#offline-holdfast-interface-export)
matches a fresh export to both producer locks, the interface laws and the
Safe client's mapped claims. Pass the reviewed copy source with
`--copy-source` to check the reported byte ranges and the opcodes at
their origins. Include the linked build with `--client-build` to check
the client's own claims against the proof units for its locked imports.
Supply the emitted files with `--client-bundle` to compare the prelude,
unit order, namespaces and mapped Gallina definitions with that build
and the local declarations.
Repeat the comparison at each join. The previous bytecode
locks fail even when the exported declarations agree.
HoldFast owns proof replay and source navigation. Keep this development
check separate from both frozen trials, the pin and installed-image evidence.

#### HoldFast and canonical machine evidence

Use [HoldFast Q25ba](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25ba) at revision `fd5e1735f4cf0bdedf55702de460873c8f197775` as the first HoldFast consumer of the shared Q35 foundation.
The [pin](tools/holdfast-pin.json) identifies the retained replays.
`run.py holdfast-pin readiness` checks their agreement and reports missing
producers. Both clients still need installed-image evidence.

The [packet input check](tools/vos/holdfast_q25ba.py#validate_packet_inputs)
matches the assembler pin in HoldFast's Git inventory to the exact
[reviewed assembler pin](tools/holdfast/packet-cheriasm-pin.json).
FreeHold tracks its [own assembler](tools/cheriasm-pin.json) separately.
The reader checks the external files
against that pin and the encoding table and ordinary sources against the
committed inventory. A tracked copy of the external package fails the check.

##### Shared machine and compiler inputs

Give [Q25am](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25am) Q35's
canonical term, memory bindings and compatibility evidence. It owns the
remaining interpretation and adequacy for the synchronous subset.
[Q25an](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25an) adds concrete
byte, loan and restoration laws. Q35l covers only Q35d's kernel trial.
Reuse a checked law only after matching the representation, assumptions
and observation model. Record and price missing cases at their owners.

Compile the pilot through the existing C/Clight lowering and CHERI-CompCert. Use `run.py model rocq` for the canonical proof input. The [retained HoldFast input binding](docs/assurance/canonical-machine-term.md#8-what-stays-owed-and-the-blocking-input) reproduces both reviewed candidate outputs against the Q35 preflight, strictly compiles the exact term on private support and rechecks its recursive kernel context. The [Q35d entry-state probe](docs/implementation/retained-evidence/q35d-stage0-entry-d52b107-20261206/manifest.json), SHA256 `907afbae1c23c4ed60ea0f75ff755814e49868cbc48a568cd40aafce729b24de`, binds the selected corpus bytes and capabilities. The [Q35d Stage 0 interpreter](docs/assurance/machine-logic-breakdown.md#q35d-stage-0) uses the private candidate's PMA configuration and separate byte and tag state. All three `vos_slot_disjoint` returns agree with Gallina. Missing PMA, instruction or argument bytes and a dropped stack tag each stop the replay. The [machine input reader](tools/vos/holdfast_q35.py) reconstructs the historical reduction source from the current probe, checks the preflight and kernel context, and reads the returns and controls from the retained output. For consecutive full packet replays it also checks that Git additions, removals and edits in the machine handoff agree with the two packet source inventories. Both general contracts remain open. Sail C++ emission belongs to model builds and [shared toolchain qualification](docs/implementation/contracts/canonical-tag-outcomes.md#emulator-isolation-check). Target execution consumes a validated simulator under the [reference execution plan](#10-emulating-the-hardware-reference-execution-and-rtl-comparison).

Reuse both clients' inputs for the [native IR target review](docs/implementation/comparisons/resident-backend-distribution.md#freehold-inputs-for-native-ir-review).
Q25dd Stage 0 checks authority through slices, branches and spills.
Compare the [ordered packet accesses](tools/vos/holdfast_packet_memory.py)
with Sail, including repeated reads. Replay [Submit and Take](tools/vos/holdfast_native_copy.py#copy_trial)
through both returns on the frozen caller, including wrap, source mutation,
generation changes and refusal. The [slot replay](tools/vos/holdfast_native_slots.py)
checks reclamation and both metadata updates between transfer and cursor
update. The [native reader](tools/vos/holdfast_native_ir.py) binds the
packet, payload and service proofs to the same erased schema 2 programs
used for execution. It checks each erasure theorem against the annotated
program and the sites in the client's source, checks the frame bounds
of every projected function and matches the ordered access digests to
the packet and copy trials. The [optimizer reader](tools/vos/holdfast_native_opt.py#observe)
checks both exports through loop expansion, scalar specialization and
inlining. A wider mask exposes an out-of-range index and must retain
the guard. The [resource reader](tools/vos/holdfast_native_resources.py#verify)
checks the optimized call graph against the spill and private storage
peaks. Derive each register span from the register operands in the
checked packet and service projections before and after renaming.
Reject missing functions and substituted register positions, and keep
immediates, slot numbers and callee identifiers out of the spans.
Exercise both assignments with `run.py test --only test_holdfast_native_ir`.
Charge each suspended caller's saves and register overflow.
Reconstruct statement bounds for both packet capacities and the staged
copy loop. For every service function, count the statements in the
checked projection before and after optimization. Include the work of
each callee, both loop bounds and the more expensive arm of each branch.
Require the reported visit bounds to match and exercise changed loop
limits, call targets and optimized bounds in
`run.py test --only test_holdfast_native_work`. Offline, bind the service
bounds to the reviewed certificate.
Measure target cycles and physical stack use separately.
The [helper histories](tools/vos/holdfast_native_history.py#exercise)
check writes visible before a bounds trap as well as successful returns.
For a loan conflict or a physical address outside memory, check that the
rejected access leaves exactly the preceding byte effects visible.
The [service checks](tools/vos/holdfast_native_copy.py#service_checks)
compare live request scans and a staged round trip across cursor wrap,
including an overwrite of the original source. Establish general
termination and refinement.
Q25dh needs the checked IR interpretation and qualified Q35p/Q35b inputs
before proving native selection and linkage. Keep the direct backend and
verified bootstrap on the [resident route](docs/implementation/comparisons/resident-backend-distribution.md#7-resident-route-decision)
for M1.10 after M8a.

[Q35b-i](docs/implementation/completion-log.md#q35b-i-identify-and-reproduce-the-primary-hart-0-sail-emission) establishes the reproducible primary hart-0 emission. [Q35n-i](docs/implementation/completion-log.md#q35n-i-complete-the-bounded-strict-sail-support-source-trial) records the strict-support source result and the bounded refusal at native inventory. Production qualification requires [Q35o's hosted emitter verdict](docs/assurance/sail-rocq-emission.md#remaining-acceptance) and [Q35q/Q35n-ii's hosted census, controls and independent cold re-import](.github/workflows/sail-support-qualification.yml). Q35p and Q35b-ii then owe binding acceptance, strict compilation, size and exact assumption closure on qualified support (with F-480's 31 floating-point axioms admitted for the canonical term under R-06-011 / R-05-164). Q35d's kernel proof also needs Q35k/l's unary and byte laws, blocked by the dependency refusals in Q35m, and Q39's accepted compiler. Q35d's evidence joins M1.2g and Q35j's stated bridge at [Q25ao](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25ao), after the machine interpretation and [concrete resource laws](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25an).

##### Packet validator and protected entry

<!-- holdfast-pin:q25ba:start -->
At `fd5e173`, Q25ar binds 1427 committed paths and 39 producer entries. Verification rechecks the first-slice, classifier and layout proof inventories. All 25 controls with recomputed manifest digests refuse, including omissions and substitutions in the proof audits and deployed-claim inventory. All 379 focused HoldFast cases across the 56 packet-pilot modules pass with zero failures, all 6 release-closure cases pass, and all 262 FreeHold HoldFast cases pass, alongside portable handoff bundle export and verification (`proof_replayed: false`). [Packet-validator development replay at `fd5e173`](docs/implementation/retained-evidence/holdfast-q25ba-fd5e173-20261229/manifest.json), SHA256 `709606dd6ca11a4832b96036420bbc722b4e0d0c9ace9c7dfcd9bf38ac5c577e`.

The compiler-backed Q25ba replay matches `64253b0` on all 14 development ELFs, 34 call observations, normalized Sail traces, generated Gallina, parser outputs, lowered C, Clight and assembly. Proof statements and assumption readings match. The replay checks 84 first-slice exports without solver-trusted obligations, and 8 classifier theorems and 19 layout and guard theorems with no axioms. Additional readiness audits check the 10-case protected-entry exclusion matrix and cold-branch scalar-profile refusal (9 zero-axiom `PacketEntryExclusion` theorems), Q25at authored packet source-core binding (130 zero-axiom theorems), and the Q25fe reflective SMT trial (12 in-fragment obligations with zero axioms and search-off replay), with `production_admission: false`. The Q39 replay matches 774 typed operations to instructions and checks 32 temporary producers for 3 addition sites. The 5 Clight theorems use 5 distinct assumptions. The private observer matches 12 Clight records for 16 operands and rejects 4 altered observations. The 3 CompCert memory theorems use the same assumptions. Shifting the stores by one byte breaks the proof. The checksum call replay checks 14 observer records and 5 theorems. The Clight call returns the selected byte under explicit external operation laws. Changing the result temporary breaks the proof. The caller replay checks 6 linkage and 6 caller theorems. The 4 loop theorems cover the complete checksum under external operation laws for 19 typed operations. The 7 decision theorems connect the validator's checksum comparison to the source rejection condition given the inputs after the guards. On rejection the first eight destination bytes are zero at block entry, the suffix and packet bytes are preserved and the caller regains write access. The 6 header theorems cover the four ordered reads after the scrub and the unsigned length conversion. Substituting the flags index for the checksum index breaks the proof. The 30 framing, guard, scrub and rejection theorems follow all four errors through result writes and return. The 29 success-path theorems cover the header and payload copies, temporary descriptor release, view publication and successful return. The specialized Clight instance discharges all 314 typed operations for the observed program. The installed compiler and machine still need correspondence evidence. Of these, 283 must preserve memory and 31 must perform the specified stores. The inventory excludes 460 other sites. The indexed staging client matches the host oracle on 350 cases. The observer detects all 3 compiled defects. HoldFast replays 10 elastic pool histories with Rocq. The full synchronous lowering maps 3 guarded additions to the corresponding operations in generated C. The source-core report binds 6 authored checksum sites and records 51 refusals. The core computes the checksum from packet bytes and proves the guarded payload reads stay within the packet extent. The report also binds the exact authored bytes and projected sites of 5 destination writes. The kernel-checked return syntax binds the exact authored bytes and projected paths of all 5 exits. The helper parser equation binds 2 authored bodies and 2 call statements. The reviewed parser equations bind the complete validator body and 5 declarations. The contract proof reads 3 complete signature-to-body intervals and derives the helper preconditions from the entry permissions and successful framing and length checks. The file proof covers all 32 declarations and the bytes between them. The bounded proof relates the outcome definitions to all five exits and checks caller restoration. The abstract classifier adds 2 frame laws for destination metadata and the original suffix.
<!-- holdfast-pin:q25ba:end -->

Use the [caller proof](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_caller.v)
and [packet resource proof](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_resources.v)
to connect the erased validator, classifier and backing bytes. Given
initialized memory, represented spans and a bounded arena, refusal
restores the caller's write access immediately. Success permits reads through
the returned view and suspends owner writes until the last loan closes. Bind
these [core laws](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25as) to
the installed machine state. [Q25at](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25at)
owns source correspondence through parsing and erasure, [Q25ap](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25ap)
contextual preservation, [Q25aq](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25aq)
exact-image admission and [Q25ar](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25ar)
each producer receipt.

HoldFast's [abstract packet layout proof](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_span_layout.v) derives pairwise object separation from the guard's ordered extent checks under the modeled 36-bit address bound. It uses role permissions, caller-initialized descriptor fields and represented spans to derive readable scalar fields and relate logical framing to backing-byte separation.

To use those laws on the deployed validator, bind the exact image's four disjoint objects and argument layout to the checked caller. Establish live bounds and rights for the arena, writable result and destination descriptor, and read access to the packet descriptor. For the protected entry, the composition-bound sentry, IDL layout and call-site derivation must establish the descriptor premises before validator metadata loads and exclude raw-entry calls. Exercise refusal of a descriptor truncated before its write-permission field, with valid short and overlapping spans that enter the validator and return `FramingShort` as controls. [Purecap switcher contract](docs/implementation/contracts/purecap-abi.md#4-calls-and-returns) · [HoldFast foreign entry](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/language/first-release.md#foreign-entry) · [Deployed claim evidence](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/compiler-route-contract.md#evidence-for-each-deployed-claim)

<!-- holdfast-pin:protected-entry:start -->
The `fd5e173` handoff reconstructs the protected component from the checked lowering, reassembles all 3 development ELFs and replays their Sail traces. Protected assembly, ELFs and normalized traces match `64253b0`. The [FreeHold reader](tools/vos/holdfast_packet_entry.py) independently uses the verified report digest and producer revision to check the retired instructions and complete guard path. The 32-byte descriptor takes the bound refusal before any guard memory event. Legal short and overlapping spans with 40-byte descriptors reach the validator and freshly write `FramingShort`. The [protected history reader](tools/vos/holdfast_packet_history.py#verify) checks 10 separate cases across all exits, with 7,411 retired instructions and 669 theorems with no axioms. The [linked execution reader](tools/vos/holdfast_packet_execution.py#Linked) checks 501 indirect accesses. The observed peak including the caller is 560 bytes against a 560-byte bound. The caller checks cover startup and resumption for 9 validator calls and 1 guard refusal. FreeHold also replays the guard on 10 recorded calls and 315 synthetic refusals. The longest path takes 72 steps against a bound of 74. The harness uses a trusted caller and shared PCC. The composition still owes the installed import sentry, IDL and caller derivation, raw-entry exclusion and exact-image admission. [Handoff replay procedure](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/README.md#freehold-packet-pilot-replay).
<!-- holdfast-pin:protected-entry:end -->

The [packet-replay validator](tools/vos/holdfast_q25ba.py) uses the [`f594585f` fixture from the broader 159-case run](docs/implementation/retained-evidence/holdfast-q25ba-f594585-20261127/manifest.json), SHA256 `eced82532d3ad3ffa0f8535b9e3b46ba6f17dd4534e9a81c496aa10ce264c6e1`.

The fixed package exports only `holdfast_packet_checked_entry`.
The [assembler check](tools/vos/composition_packet.py) examines untaken
branches, restricts calls to earlier routines and checks link saves,
direct stack stores and return sequences. Only the guard's success edge
reaches the raw wrapper. The [receipt verifier](tools/vos/composition_packet_receipt.py#verify_active)
checked the recipe, CAS objects, executable bytes and protected entry
traces against the active packet replay. The
[placement replay](tools/vos/holdfast_packet_placement.py#projection)
matched every protected exit at every checked base through caller
resumption and termination.
[Q25ba-bound packet package and translated Sail calls at `fd5e173`](docs/implementation/retained-evidence/holdfast-packet-package-fd5e173-20261229/manifest.json), SHA256 `d86d2473647e552f09b002a17416fbabcd79a19a46ee8aa87085a728d11a6f97`.
[Q25ba-bound packet package at `64253b0`](docs/implementation/retained-evidence/holdfast-packet-package-64253b0-20261229/manifest.json), SHA256 `6dfb9bed7195d11a7c9bbc27edc7c7d1d0b45bdf877e3895dcfb134b1698e648`.

Use the [protected histories](tools/vos/holdfast_packet_history.py#verify)
to test the fixed package at each checked FirstClass placement.
For every exit, keep the caller and its data at their original addresses.
Change only the caller's derivation of the checked entry. Execute the
unchanged package bytes on the same Sail simulator and profile. Require
the complete retirement sequence through caller resumption and exit to
match after translating component PCs, the entry derivation and internal
return sentries, including tagged stack spills. Reject a changed target,
access, tag or return even when the result agrees. Bind each comparison
to the packet package verification and recheck its expected trace digests
offline. Use `run.py test --only test_composition_packet_receipt` for
refusal controls. The development caller retains its shared PCC.

The [encoding comparison](tools/vos/holdfast_packet_encoding.py#projection)
decodes every linked instruction under both projects' tables, including
untaken branches. It checks signed offsets, resolved targets and the
reconstructed words. Offline readiness checks the receipt against the
table digests and the component extent in every protected history.
Repeating the decode requires the linked bytes and HoldFast's table.

[Previous packet package at `b8b4875`](docs/implementation/retained-evidence/holdfast-packet-package-b8b4875-20261229/manifest.json), SHA256 `2568c5d55e29b67ded6d41b216f89590e7324cc4a941e870a394c5d8056719ef`.

The [development caller check](docs/implementation/contracts/fixed-packages.md#protected-holdfast-packet-call-layout) follows the four stack-derived arguments, their packed bounds and IDL rights through the sealed call and return. It checks the forward and backward sentries and fresh initialization of both descriptors and backing spans. The assembler bounds nested frames at 240 bytes within the caller's 16,064 available bytes. The short and overlapping traces each use 112 bytes. The truncated descriptor reaches no callee frame. The reader checks each observed frame, saved link and tagged return against the caller's authority. Offline readiness reconstructs the ordered instruction words, guard path, fresh result and exit from the report-bound traces. Verifying the loaded ELF and CAS bytes requires the live package. The harness seals its own entry under shared PCC. The [installed call path](docs/implementation/contracts/purecap-abi.md#4-calls-and-returns) still requires the measured switcher, import sentry, installed caller's authority derivation, raw-entry exclusion and exact-image admission.

The [`d52b107` package fixture](docs/implementation/retained-evidence/holdfast-packet-package-d52b107-20261206/manifest.json), SHA256 `5b62fc9045f01dd638a7dc5a67c8efb624e33e60a0fb7fbf0c2a8289217cfe62`, predates the instruction-offset digest. The receipt tests use its original traces.

##### What the development replays establish

The [pilot reader](tools/vos/holdfast_pilot.py#verify) binds the portable
handoff, Clight decision, both native exports, slot proof and projected
Rocq input to one run. [Readiness](tools/vos/holdfast_readiness.py)
checks the [producer inventory](tools/vos/holdfast_handoff_census.py),
source changes, toolchain and model identities against the active pin.
With the portable bundle, verify assembly, ELF and normalized Sail traces.
Keep the untaken-branch control. Changing one instruction on the failure
path must fail the scalar scan even when the retired traces agree.

**Source.** The [file parser](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_package_syntax.v)
and [authored core](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_authored_core.v)
bind declarations, contracts, guards, calls, destination writes and exits
to source bytes. The [outcome proof](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_outcome_syntax.v)
detects a changed payload limit. The [frontend comparison](tools/vos/holdfast_frontend.py)
checks erasure, arithmetic and loans. Keep the first-slice source map
separate from the [full synchronous lowering](tools/vos/holdfast_frontend.py#verify_lowering).
[Elaborated execution](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_elaborated_execution.v)
and the [entry bridge](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_entry_bridge.v)
connect the validator to the [guarded resources](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_guarded_resources.v)
and [result storage](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_result_storage.v).
The installed caller must supply the store history, decoded capabilities,
address bounds and live permissions for that proof.

**Compiler.** The [Clight reader](tools/vos/holdfast_clight.py) checks
typed expressions and the [memory proof](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/toolchain/PacketClightMemory.v)
for initialized spans in one block. The rebuild and observer remain trusted
for types omitted by the printer. The [caller](tools/vos/holdfast_clight_caller.py#verify_caller),
[read](tools/vos/holdfast_clight_read.py#verify_read),
[loop](tools/vos/holdfast_clight_loop.py#verify_loop) and
[decision](tools/vos/holdfast_clight_decision.py#verify_decision)
checks follow the checksum through rejection block entry. The
[framing reader](tools/vos/holdfast_clight_framing.py#verify_framing)
checks the length tests and both orders of the nonempty spans. Touching
spans pass. Short or overlapping spans fail before the scrub. Otherwise
the validator clears eight destination bytes before the
[header reads](tools/vos/holdfast_clight_header.py#verify_header) and
checks the magic, flags, payload limit and extents.

The [rejection reader](tools/vos/holdfast_clight_reject.py#verify_rejections)
checks all four errors through invalidation of the view and return.
The nine fields occupy 52 bytes of the 56-byte result. The Clight proof
requires separate descriptor, backing and result blocks with the stated
access rights. It permits either packet write bit and only reads the
packet. The [success reader](tools/vos/holdfast_clight_success.py#verify_success)
checks the header writes, the payload loop, release of the temporary
descriptors and publication of the returned view. The
[operation reader](tools/vos/holdfast_clight_coverage.py#verify_coverage)
joins the five conditional returns to the observed builtin types, call
premises and memory effects. The [instance reader](tools/vos/holdfast_clight_instance.py#verify_instance)
checks the [specialized dispatcher](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/README.md#packet-compiler-instance)
against those same operations and the complete observed functions. Its
entry proof assumes successful preparation of fresh blocks with coherent
backing bytes and a writable result. Derive these premises from the installed
caller and show that the installed compiler and machine implement the
observed operations, symbol bindings and memory effects.

The [portable Sail reader](tools/vos/holdfast_packet_memory.py#verify)
checks the order of descriptor loads, arena accesses and result stores
alongside checksum returns on every first-slice call. Success writes a
writable view before clearing its write bit. Keep the result private
until return. These calls use the development harness. For the protected
entry, the [history reader](tools/vos/holdfast_packet_history.py#verify)
starts with the caller's capabilities and follows every retired instruction
through the guard and return. It checks control flow, register values,
bounds, stack frames and ordered memory effects against Sail for descriptor
truncation and every first-slice scenario. Readiness requires the executable
digest to match the selected fixed package.

The [linked execution proof](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/README.md#linked-packet-execution)
compares the evaluator's ordered effects with the Sail transcript. The
[FreeHold projection](tools/vos/holdfast_packet_execution.py#Linked) binds
the caller's roots, executable words, stack transfers and retirements to
the proof inputs. The [guard replay](tools/vos/holdfast_packet_history.py#_guard_replay)
joins the observed instructions by entry offset. It replays the Sail
calls and separately perturbs the incoming capabilities to exercise
every refusal branch. Those probes use the local interpreter.
The [sentry checks](tools/vos/holdfast_packet_execution.py#_sentry_subjects)
require the entry, callback and restored descriptor theorems to name
that same linked image. The guard step bound excludes callback and
switcher work.

The [caller checks](tools/vos/holdfast_packet_history.py#_Roundtrip)
inspect stack bytes and tags at validator entry and caller resumption.
They check descriptor fields, backing bytes and the published result.
A truncated descriptor must return directly from the guard.
The [proof projection](tools/vos/holdfast_packet_execution.py#_roundtrip_subjects)
binds those boundaries to the linked caller, its initialization stores
and the validator transcript. The interrupted executions in the proof
depend on the switcher premises. The Sail runs are uninterrupted.
The [callback order checks](tools/vos/holdfast_packet_execution.py#_handoff_subjects)
bind each transcript to the refusal or validator proof. The
[reader and owner probes](tools/vos/holdfast_packet_loans.py#exercise)
interpret the linked routines on copies of the resumed state. Check
payload reads, both bounds and write denial. Clear both readers' registers
on close and reject owner access while a reader remains. After release,
test each destination store against the exact byte and tag changes.
These probes extend the local replay beyond the recorded Sail calls.

Across calls the [reader session](tools/vos/holdfast_packet_execution.py#_session)
checks sharing, stale handles and refusal to replace a live view. An empty
success still blocks the owner until the last close. Only allocation state
and handles cross these images. They use independent memories and a shared
PCC. Establish the installed dispatch path, private saved roots, authenticated
handles and persistent invocation counter before relying on these laws.

**Copy service.** The [placement check](tools/composer/README.md#retained-copy-service-development-bytes)
matches the ELF, executable extent and public ABI offsets to the target
envelope. Readiness binds the caller and live-ID proofs to the selected
qualification. The [provider reader](tools/vos/holdfast_copy.py) checks both
locks, call targets and stale-lock refusal. The [footprint reader](tools/vos/holdfast_footprint.py)
checks caller accesses for both adapters and the overread control.
Offline verification uses retained observations. Proof replay and live
ELF and CAS verification need the original inputs.

<!-- holdfast-pin:q35:start -->
At `fd5e173`, the native Q35 handoff matches the 9 producer contracts' Owner, Start and Check clauses and records a passing emitter preflight for the model at replay. The paired emulator identities and private caller inputs still bind the historical model sources. Those identities carry forward the development audit of 1,079 closed declarations and both recursive kernel contexts with 31 classified floating-point axioms. Both substitution controls refuse and all 29 focused emitter and tag-outcome checks pass. [Canonical caller replay and remaining acceptance](docs/assurance/sail-memory-bindings.md#bound-and-remaining-acceptance) · [Frozen emitter comparison](docs/assurance/sail-rocq-emission.md#canonical-main-frozen-comparison).
<!-- holdfast-pin:q35:end -->

##### Independent copy-service baseline

The standalone copy-service recipe at `569951b7` passes strict C17 syntax and reproduces the prepared files of the frozen `498127d6` baseline. The standalone assembly, notification replay and target envelope bind this source record. [Standalone copy-service source record](docs/implementation/retained-evidence/holdfast-q25bb-source-bundle-20261125/manifest.json), SHA256 `e6fc02dc339d71650a6e32acae67d2e8294c392a291823be76ffeb05b4967e56`.

<!-- holdfast-pin:q25bb:start -->
At `fd5e173`, Q25bb reproduces the 9 frozen `498127d6` preparation outputs and passes strict C17 syntax. All 16 ELFs, normalized Sail traces and 5 native-to-target exits match `64253b0`. The service matches both fixed placements at 5,436 RX bytes and 8 public ABI offsets. The local trial replays all 15 copy-service laws and 111 package claims with zero assumptions. The same AArch64 caller object replays at both provider layouts. Independently regenerated locks match their receipts, and the old lock refuses the reordered provider. The revised purecap adapter footprint check passes CompCert 3.17 replay and catches all 7 footprint fault controls. [Copy-service development replay at `fd5e173`](docs/implementation/retained-evidence/holdfast-q25bb-pin-fd5e173-20261229/manifest.json), SHA256 `fbb597528e0c64afc95619bc6754d9db6b8d88abfa5956c9f7c274b8c71db84b`.
<!-- holdfast-pin:q25bb:end -->

[Prior copy-service development replay at `64253b0`](docs/implementation/retained-evidence/holdfast-q25bb-pin-64253b0-20261229/manifest.json), SHA256 `d6dcd9c87ac4e372007cbef50dbb9ed1ec6df9ace7f197ec13ef3500af2c45b0`.
[Prior copy-service development replay at `b8b4875`](docs/implementation/retained-evidence/holdfast-q25bb-pin-b8b4875-20261229/manifest.json), SHA256 `928522f710edb383e49ba26196232f7d44e03dc6d18be7ae505ff43acb5ec1ee`.

The [provider comparison](tools/vos/holdfast_copy.py#verify_providers)
reconstructs the package and ABI locks before and after the private slot
table refactoring. It checks imported calls, release effects and the
refusal controls. For the separate packet and copy builds at `fd5e173`,
require each lane's exact Menhir executable digest. Their build inputs
match. A local ELF section comparison found differences only in the GNU
build ID and debug information. Require identical parser inputs, generated
parser and runtime identities across the two lanes. Check substituted
or exchanged generator identities with `run.py test --only test_holdfast_copy`.
The independent client trial and installed evidence remain open.

The reviewed extent-disjointness lowering changes the adapted purecap assembly and images, distinct from the frozen standalone C baseline. The independent footprint reader still observes no caller-buffer access on refusals, the requested read on successful submit and the requested write on successful take. It detects the compiled overread control despite HTIF `0`. The active copy-service replay retains the measured retired-instruction and executable-byte counts, the changed adapter identities and the footprint controls.

The current lowering materializes byte and metadata offsets before
combining values or making nested calls. The adapter replay binds the
resulting C and assembly digests and checks the same caller read and write
sets. The linked provider calls still target the two checked private layouts.

The configuration-bound reader matches both retained images and places each copy-service RX reservation in first-class memory under the exact model configuration. The development bundle validator checks the frozen source revision, per-call instruction, write and stack observations, and their summaries. [Configuration-bound copy-service placements](docs/implementation/retained-evidence/q25bb-configured-fixed-placements-20261130/manifest.json), SHA256 `edfd1e795f533d9be006ffa04f5ee2acf33f0c8e64edb2217416300ee8cd71bf`.

The composed-image exporter also reports the static loaded bytes and package reservations against the exact model configuration. Both translated notification images match an independent ELF reading by memory class. These measurements cover static storage. The installed runtime peaks and qualified cycles remain due at the authenticated baseline. [Image-bound static storage by memory class](docs/implementation/retained-evidence/q25bb-composed-static-storage-20261130/manifest.json), SHA256 `75941b3920f00149558dd8448c1193a12c6d670e189d1afb02b6ab9ac25cde0e`.

The [comparison helper from `4784128`](docs/implementation/retained-evidence/holdfast-q25bb-pin-4784128-20261202/compare.py.txt), SHA256 `2ee482dad3c18a00d4253b58ff912e58ff82b2a397a8d26f3d1aa94b94f67543`, supplies the comparison procedure. The fixed-placement, activation and resource observations are bound to the [`74753bf` replay and development envelope](docs/implementation/retained-evidence/holdfast-q25bb-pin-74753bf-20261130/manifest.json), SHA256 `4e92dbfde6a3c1c9ccfb752a48d59839b3927b4d0d2ccdaefb488848b9e71152`. The [target replay tests](tools/tests/test_copy_q25bb_client.py) validate that fixture.

The [scalar join](docs/implementation/completion-log.md#m71e-realize-the-copy-based-service)
compares behavior on a different source and producer closure. The
[fixed-package observer](docs/implementation/completion-log.md#m71a-i-observe-and-replay-exact-fixed-package-images)
establishes development placement. For the [trial baseline](#holdfast-adoption-decision),
use the [installed copy-service export](docs/implementation/contracts/production-admission.md#first-case-eligibility-and-consumer-disposition).
Require Q39 and Q43 hosted verdicts, M7.1a/d's authenticated installation,
the service producer's derivation, Q2c's artifact record and M7.1c's TAL and
CIC verdicts. Retired instruction counts and static reservations leave
per-case cycles and installed storage peaks open.

The development compiler emits identical purecap assembly from the standalone unit and its preprocessed input. Both adapters are required to link the reproducible notification harness ELF. [Standalone purecap assembly and link controls](docs/implementation/retained-evidence/holdfast-q25bb-standalone-assembly-20261125/manifest.json), SHA256 `566158ee04d4b70fbd5a54928357a98d1f0945c16da5ffa1f3ba94b5b294d34b`.

The notification harness returns HTIF `0` on the source-bound Sail build. An independent reader compares both archived ELFs with the executed trace and refuses changed instructions and HTIF exits. The extended workload measures development bounds across all eight public entries. [Notification replay](docs/implementation/retained-evidence/holdfast-q25bb-standalone-runtime-20261125/manifest.json), SHA256 `e7fe1bbfd9082892d03466e4ebdb207e294cebd0fb65b0150464e90542668a92`. [Independent ELF and trace check](docs/implementation/retained-evidence/holdfast-q25bb-standalone-elf-observation-20261125/manifest.json), SHA256 `3a20e796ee587aafa69b03a4feace8a19f34054021d69602abaa6343e0c7213d`. [Target execution envelope](docs/implementation/retained-evidence/holdfast-q25bb-target-envelope-20261126/manifest.json), SHA256 `16ce192a39c57eaf622e8e090e149e090c5b9c1e781377887bf09c630b8d19f0`.

The extended native caller rejects five compiled defects that survive the original controls for snapshot, refusal and short-copy behavior. [Native copy-service caller controls](docs/implementation/retained-evidence/holdfast-q25bb-caller-controls-20261125/manifest.json), SHA256 `0af054614da42bd4d939d719436792ae7cf6d852cc087986c12c090e89945fd2`. The replay stages the committed HoldFast caller and toolchain and checks that the target and native reports bind the same revision and caller bytes. The [target replay tests](tools/tests/test_copy_q25bb_client.py) use the [`f594585f` control fixture](docs/implementation/retained-evidence/holdfast-q25bb-purecap-client-f594585-20261127/manifest.json), SHA256 `9fed6efab3e723f31dc139dc04c2731a120d95d7dae5a38be384e8ed8bdc75b3`.

#### Reuse across milestones

| Work package | Start and overlap | Integration boundary |
| --- | --- | --- |
| Compiler and component owners | Keep Q39's sealed pair and Q43's reuse context fixed for the scalar campaign. Prepare post-M8a optimizer and freeze inputs separately. | Use M1.2f's differential driver for staged comparisons. A changed compiler or ABI requires fresh affected evidence. Preservation, production and freeze checks keep their own predicates. |
| Composition and measurement | M7.1 settles the roster and assigns lowering of statement-only members early; M7.2/M7.3 prepare instrumentation together | Both analyses consume the same accepted roster, sharing captures where their workloads match; M8a consumes their distinct verdicts |
| Wasm and desktop | Prepare the exact-module evidence interface with the host, engine and producer interfaces. Once M8a and credible supply permit implementation, test the producer port and qualify engine semantics concurrently. | Q34g owns the engine, Q34h the native producer, Q50c the object judgment and Q34f the workflow. Q34e and Q34i use the admitted results for the loaded desktop. |
| Compute source adapters and native dispatch | Q30d fixes relation signatures with Q30a's feature map; Q30b and Q30c prepare adapters beside Q30e's lowering proofs and Q30f's handle/pool implementation | One reduction/stencil/GEMM population carries route-specific source identities and expected results. Accepted correspondence, lowering and dispatch join before either pilot is called admitted |
| Scalar RTL and platform | R1b curates datapath modules; R1c-ii prepares independent device wrappers against reviewed ports; R2 prepares trace/BMC harnesses; R3 prepares image loading | Whole-SoC and corpus checks use real core/device outputs; R3 joins M7.1's image; M8b need not wait for M7.2/M7.3 |
| Long-lead physical and board work | R5 prepares specimen/provenance protocols, M9a prepares activation analysis, M3.6b prepares timing observation, and M9 prepares board constraints | Physical qualification consumes measured parts and composition inputs; FPGA boot consumes R3. Modeled constants suffice only for the co-simulation claims |
| Bounded assessment and deferred host work | Use spare capacity for the open task's smallest decision or experiment, including independent document acts and contract/harness preparation | A decision or prototype releases only its named consumers; scope-cut proofs and new datapaths keep their own entry gates |

Resume at the recorded revision and unmet predicate. Run the cheapest
rejection check first. Exercise one positive and refusal case before expanding
the generated population. Stop optional experiments at their rejection criteria.
Assign and price missing mandatory work at its owner. Reuse evidence only
for identical sources, configuration, assumptions and output identity.

Reuse producers across consumers. Q34g owns Wasm core fixtures and the
comparison runner. Q34f adds lifecycle and target tests, and Q34h producer
evidence. Q30b owns the compute pilot corpus. Q30c/Q30e add route and
lowering cases. M1.2f owns the compiler differential driver and M5.3 the
modeled block-device contract. M7.1 owns the image and recipe, R3 the RTL
comparison, and Q10 the product verdict. Q2c assigns missing foundations. [Q21b](docs/implementation/completion-log.md#q21b-price-the-compiler-alternatives-and-define-their-artifact-trial)
sets the conditions for reopening a compiler comparison. Return defects to
their producers.

M7.1d owns the typed composition input for M7.1a/b/c and M6.10. Record
package identities and choices once, with distinct startup dependencies,
handler edges and placement. Generate manifest, package graph input, recipe
membership and admission request skeleton. Each consumer checks its own
projection and joins the real target.
[Composition inputs and projections](docs/implementation/contracts/boot-roster.md#production-composition-input-and-projections)

M5.4, Q32b and Q42a reuse M5.3d's stage/publish/reopen path and crash-cut runner
with independent freshness, consent and recovery verdicts. Q44 consumes
the scalar completion interface and owns its resident adapter. Q32b and Q34f
qualify lifecycle correspondence before sharing retirement machinery.
M4.4b-ii owns later group/elastic extensions, outside Q44 and M8a.
[Publication checkpoint](docs/implementation/storage-recovery-policy.md#early-executable-publication-checkpoint)

M6.2b-0a may run its bounded feasibility checkpoint before M8a when source,
profile, real exports and review capacity exist. Establish the canonical
byte/environment and cumulative-cost interface, then check an actual
serialized proof. M6.2b-0b and M6.2b-ii stay after M8a and accepted predecessors.
The compiler-to-boot path keeps priority.

Keep handset, ensemble, immutable-module, browser and later compute work
at their owners. A first-release blocking predicate can pull in the work it
needs. Q24 compares a qualified cold-swap candidate before opening host-live
replacement, with a cold-only verdict independent of Q24g. Q22f selects one
storage index through a composition-bound comparison before further engine
implementation. Include the partial B+ implementation as a candidate.

Reduce estimates only for named work that a decision removes or qualified
reuse supplies. Retain acquisition, qualification, integration and fallback costs,
and reprice failed reuse at its owner. Estimate elapsed delivery only from
measured durations, producer dependencies, review capacity and contention.

##### Pool accounting across clients

Use HoldFast's [bounded pool histories](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/language/first-release.md#bounded-pool-accounting)
for Q34c's native pool, Q47's Rust scratch space and M1.10's resumable passes.
Replay allocation, multiple readers, release, exhaustion during quarantine,
drain, reuse and a stale close or release. Project each matching transition onto the
[pool model](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/bounded_pool.v).
A release ends the payload charge. The backing stays occupied until
reclamation. Track peak payload, occupied backing and total reservation
separately. Charge the actual slot layout, metadata, retained copies,
caller views and stack on each target.

The [FreeHold pool client](tools/vos/holdfast_pool.py) projects the host
allocator's quarantine and reuse transitions onto HoldFast's checker.
The client keeps a retained copy across release and checks both refusal
state and memory accounting. A host close must name the holder and the
individual borrow. A stale close after reuse must leave the new reader
live through a refused write and allow a second drain after its own close.
Only reader counts reach the pool model. The client maps the completed
barrier and sweep to a single reclaim. The projection
leaves target authority, layout and stack costs open.

Use the same event order for comparisons. Establish each holder's authority
to close independently of the model's reader count. FreeHold's
[pool service](components/pool/README.md) still needs exact narrowing,
zeroing, the holder barrier and the revocation sweep. M7.2 supplies actual
roster measurements to Q49f. The model histories add no boot prerequisite.

### Risks to the sequencing

Each row names the deciding work or bounding property and retains completed findings.

| Risk | Severity | What answers it |
| --- | --- | --- |
| **Limited attended authority-class calibration sample.** | High for conclusions, low for actions | [Calibration records](#calibration-record) own the sample; generated results report its fit. The ratio informs range width and a separate calibrated total, not a claim that every member overran. Attended and agent-parallel clocks/fits remain separate. |
| **M1.1b forfeits SECOMP's robust-preservation integration path.** | High: [§5](docs/spec.md#5-languages--verification) end-state | The decision records each arm and forfeit. Recomposition, blame and back-translation concern the compartment layer, not `cheririscV/`, so retain the front/middle-end pin. Refusing the arm costs M1.2's repricing, not that structure. |
| **CHERI-seL4 licensing foreclosed the start-from.** | Taken: M4.4, M6.3a and M6.5a repriced upward | S7's four passes took 6 h and found GPL-2.0-only tags in 733 of 1,045 tracked files, including CHERI contributions. M4.1b chose fresh authorship at 0.4 h; all three reprices are applied. Remaining exposure is authorship. |
| **Composed boot exceeds the Sail emulator's throughput budget.** | High for the retired M2 scope | S4 found throughput sufficient through M6. M7.1 measures composed boot against S4's budget. The [M2 disposition](docs/implementation/completion-log.md#m2--fast-emulator-struck) records the reopening criterion and the historical source references. |
| **Register changes invalidate Gallina authoring.** | Medium | S1 runs first. M4.2a authored fixed obligations and refused unsettled ones. |
| **Tier B misses a defect a full read would catch.** | Medium | Each created fact needs a holder rule and the checker/mutation gates. Review determines absence of Tier-A edits; K-84 checks the holder declaration. S14 declined a second unattended runner on measured evidence. |
| **The model bundle cannot replace parser inputs.** | Answered partially | S15 found the bundle had never built on this host and four live parsers, `banks.py` having moved to quarantine at S16. All four now read its definitions. None of the seven rules retires: they hold hand-authored prose or SystemVerilog figures, which need separately scoped, currently unpriced generators. |
| **Generation propagates a wrong fact consistently.** | Medium | Existing evidence favors checked generation: K-79's sites previously had no holder; K-54's first run exposed an unnoticed document disagreement. |
| **The Gallina generator dividend fails to materialize.** | Measured adverse for statements | At M3.2, with S13a/b present, QuickChick and enumerative grids killed nothing; all 244 kills came from prover/assumption-gate compilation refusal. The remedy requires `Require`, generators over the artifact's own types and computable decider shadows, as M3.2 specifies and M4.3 applied once to the kernel. Credit remains small and item-specific. |
| **The first checker-admitted member lacks production evidence.** | High for M8a and the image shared with R3 | M6.2a's reference path cannot supply executable TAL, correspondence, actual CIC checking or authenticated publication. Test the [admission foundations](#production-admission-foundations) on a whole member first. M6.2b retains the separate resident checker qualification. |
| **Review capacity cannot support the lanes.** | High for calendar | Lane 1's serial queue is discharged; Tier-A reading remains the limit. New lanes need fixed inputs, exclusive writes and reserved review/build capacity. Clear growing review queues before opening more; disposition totals/joins imply no fixed lane count. |
| **Rupicola lacks the required target.** | Answered; route split | M6.1a's subset blockers are higher-order code (73 of 100 definitional commands), not inductive datatypes (zero sites) or general recursion (three nullary enumerations). The verified exit emits 39 RV32I words without capabilities, forbidden by R-18-002. The reaching exit's printer has no theorem and depends on M1.2's backend. CompCert-C/VST remains default. |
| **Sail-to-µSail translator licensing is unclear.** | Answered | Terms are in `default.nix`, `nanosail.nix` and `monads.nix`: each states `licenses.bsd2` for its whole source derivation, and their `pname` values cover all three shipped packages. Automated translation is available; vendoring must compose the retained notice from `dune-project`'s authors. Hand translation remains fallback. [THIRD-PARTY.md](THIRD-PARTY.md) owns the reading and next-incorporation rule. |
| **S16's quarantined instruments rot.** | Low-medium | Instruments moved with selftests; K-83 bars outside imports/launches. Their two contract documents remain in `docs/`, still checked by K-70/K-55. Quarantine moved machinery, not obligations. |
| **Security correctness does not establish a useful product.** | High for product, low for security architecture | Q1 split the performance headline into five sourced comparator/evidence claims and authored [the product gate](docs/implementation/contracts/product-gate.md), whose limits admission does not check. Verdicts await an image; envelope values await product-owner ratification. Q10 joins useful behavior, correspondence, resource accounting and physical feasibility, revising scope if credible resources cannot meet the laptop floor. The prior handset-to-laptop/elastic-desktop register amendment is taken; Q34 owns its resulting work. |

### Considered and rejected

Retained decisions, following [the alternatives register](docs/background/architectural-alternatives.md).

- **Presentation feedback exposing another surface's completion time.** R-15-236c already forbids the observation, including through one surface's present callback. The line-period deadline belongs to the scanout reservation (R-11-008, R-15-230); compositor occupants are permuted at major-frame boundaries (R-11-023), and their bound is against the next reserved scanout (R-11-022a). Q17 opens no implementation work for this declined feedback.

- **Post-processing stock `ccomp -S` output for purecap.** Integer writes yield untagged capabilities (M0.6e e3, R-05-136), so RV64 pointer arithmetic clears tags. Capability-increment rewrites need type information erased by `Asm`, where CompCert conflates 64-bit pointers and integers. M1.1b instead concentrates changes in `Asmgen` and the calling convention.
- **Cutting checker rules, mutation selftests or co-reads to reduce review.** These enable Tier B; removing them increases irreducible full-read work.
- **CHERIoT-Ibex as main core.** Its distinct compressed encoding violates R-15-005's single-encoding requirement.
- **Further build parallelism.** I5/I6/I10 found clang halved generated-unit compilation, leaving Sail's single-threaded emission beyond compiler-mode changes. S9's hardware findings remain useful for correctness, not throughput.
- **Deleting `model/dependencies/`.** S3 found live consumers for every member: softfloat serves surviving vector floating point; `asio` serves S11 sockets.
- **Raising the attended-hours budget.** This requires an external decision.
- **Another fast emulator, whole-system simulator or proof language without a demonstrated blocker.** S4 found no emulator-bound loop before M7.1; a third proof language expands the two-language discipline.
- **Treating extracted host execution as device capability/timing/hardware evidence.** Host processor/runtime dependencies require Q10's separate host-product assurance argument.
- **Inheriting source/device correspondence by compiling generated integer-pointer C.** M1.6 found no theorem for the reaching exit's printer; Q2 audits the relation still needed at that boundary.
- **Calling simulator parameters physical memory qualification.** R-15-247m requires measured macros and overheads. Q6 uses Ramulator2/OpenRAM as comparators; neither qualifies the proposed stack.
- **Adding improvements to one bottleneck or crediting baseline vectorization, quantization and synthesis again.** Q1/Q8 keep separate scenarios and bound partial speedups at whole-program scope.
- **Installing all candidate dependencies.** Select an experiment, review/pin its dependencies, then answer its question before expanding. Q6 simulators and Q5's solver depend on their prior comparison/enumeration; the solver also needs Q27a's disposition.
- **Importing certified constraint-programming or pseudo-Boolean optimization for certified-optimal layouts.** Q27a records each candidate's disposition against the register. R-05-066 still permits untrusted search revalidated by existing checks, without a certificate-checking import.

### S · Serial-path decisions and program instruments

Shared decisions, prerequisites and instruments sit outside the milestone track because they enable several deliverables. **Close a decision by taking an arm and recording its forfeits before pricing downstream work against it. Author an instrument before opening its dependent lane.**

* [ ] **S5 · Author the TRNG source's stochastic model** · 6 h, range 4–8 · X
  * **Partial:** [The TRNG source-model contract](docs/hardware/trng-source-model-contract.md) supplies the submission schema, nine-clause review, start-up budget derivation and thirteen missing inputs; its [assignment acts](docs/hardware/trng-source-model-contract.md#9-assignment-and-selection-acts-for-the-owed-inputs) name their selection, characterization, register and review owners. No TRNG, supplier model or physical characterization is supplied; every derived symbol and review clause remains owed.
  * **Execute:** Prepare the schema and review alongside S6, using assumptions justified for the selected source; stop with named missing inputs otherwise. Reuse the implemented architectural RoT. R-15-241b/R-15-241c's start-up sample budget requires this stochastic model, which M3.1 found unassigned. Operational qualification stays after M8a; it is not a boot condition.
* [ ] **S6 · Author the [§16](docs/spec.md#16-reliability) deterministic-replay nondeterminism record**
  * `S6-i` proves the closed four-source classification, monotonic coordinates, pre-invocation capacity reservation, sticky failure latch, and demand-cursor semantics in [ReplayRecord.v](proofs/ReplayRecord.v) and delivers the bounded GC-free C17 recorder, HMAC-SHA256 commitment sealer, and cursor verifier under ASan/UBSan and compiled mutation controls; `S6-ii` retains public-source adapters, RoT sealing/writer integration, signed-image admission, and paired complete-machine replay.
  * [ ] **S6-ii · Connect public-source adapters, RoT sealing and complete-machine replay** · 14 h, range 8–20 · I
    * **Runtime checkpoint accepted:** [The evidence](docs/implementation/development-entropy-replay-checkpoint.md) checks generated Sail direct, MMIO and watchdog calls, bounded recording, authenticated own-entropy replay and refusals against the [checkpoint contract](docs/implementation/contracts/development-entropy-replay.md). Its scope decision records missing production inputs and selection rationale. S6's production and complete-machine predicate remains open.
    * **Estimate basis:** remaining attended work after qualified production inputs exist: public-source adapter and schema integration 2–6 h; complete-machine capture, event order and replay 2–6 h; actual writer, seal and signed-image admission joins 2–4 h; CT-scoped comparison, refusal qualification and evidence review 2–4 h. The accepted observer, development runtime checkpoints, and `S6-i` recorder/proofs are reused without pricing their authoring again.
    * **Estimate prerequisites:** S5's source characterization; actual public time, link and sentinel services and schemas; production-qualified DRBG, commitment writer, RoT sealing and export authentication; the composed schedule and signed image; applicable CT/noninterference proofs and the required nonce-export and slow-clock decisions. Their creation and dependency waits are outside this integration range. M3.2's completed firmware specification and M3.4's references and functional statements do not supply the executable writer and seal. Name and separately price any missing implementation foundation before opening production work; no missing foundation is assigned zero effort.
    * **Observer checkpoint:** The synchronous C++ callback exposes every root draw, including watchdog and MMIO draws, before return under [the observer contract](docs/implementation/contracts/entropy-observer.md). Bounded RootProducer records sealed events and latches failures. Generated Sail observer and stable bundled model tests pass.
    * **Execute:** Inventory the nondeterministic inputs and replay fields from the existing interfaces, then review the record and refusal cases before wiring it. Author the schema alongside S5; join actual entropy-source assumptions only where needed. Reuse the trace infrastructure and keep a seeded PRNG from standing in for the record.
    * **Operational predicate:** [The record contract](docs/implementation/contracts/replay-record.md) fixes the closed source set, bounded body, independent bindings, event coordinates and refusals. `S6-ii` owns adapters and qualification against R-15-241 and R-16-015 through R-16-022: production recording, public-interface validation, qualified executable writer, RoT sealing, authenticated image binding and independently bound complete-machine replay. M3.2's specification and M3.4's functional references do not supply that writer or seal. S5 owns source characterization; delivery stays after M8a.
    * **Host foundation:** [The fixtures](tools/vos/replay_record.py) check complete bodies and independent binding/count/interface descriptors. The recorder reserves maximum payload capacity before source invocation, validates public fixture bytes and refuses finalization after failure. Its demand cursor rejects mismatches, exhaustion and trailing events. Adapter failures abort the recorder, including trace interruption, retire regression and declined sealing, preventing finalization of an uncertain prefix. `run.py test --only replay` exercises admission, sequencing and refusals; independent review covers capacity, callback failure and finalization.
    * **Producer adapters authored:** [The adapter](tools/vos/replay_adapter.py) derives RoT windows from the composition, door offsets and admitted widths from model declarations/guards, and draw sites from its call graph. Added doors or root callers fail controls. Captures must not also use the old MMIO entropy producer. These adapters and structural fixtures do not close operational qualification.

**S subtotal:** 173.8 h · 4% · 153.8 h complete · open range 12–28 h.

<a id="q-assessment-actions"></a>

### Q · Assessment actions

Assessment actions are priced, sequenced and closed here. [The critique's product assessment](docs/background/critique.md#the-two-theses) raises the first ten; later actions compare the register with external evidence. Optional comparisons may close by rejecting a candidate. Contract qualification may release an existing build item: Q22a supplies M4.4's revocation interface alongside compiler and firmware work, without claiming implementation or full proof. Dispatch clauses govern dependencies; later witness, attestation and physical claims require their named evidence and stay outside M8a.

Reuse selected instruments, connect generated implementations to the target, measure useful workloads and independently check static resources. For capacity, reduce data and improve placement before changing topology for a large physical gain. Public immutable weights are the narrow external-store experiment; more-transistor SRAM buys stability/voltage margin rather than density, and matrix throughput cannot lift a weight-bandwidth ceiling. Credit [performance estimates](docs/performance/performance-estimates.md) only for measured improvements over their assumed baseline; accepting an item or implementing an already-assumed feature earns no additional gain.

**Assessment dispatch uses the remaining child and its unmet acceptance clauses.** Reuse landed contracts, instruments and review decisions; a completed setup or a reasoned rejection does not authorize commissioning its conditional implementation again.

The completed qualifications and canceled trials supply reusable decisions and the comparison contract. A new trial needs a concrete blocked consumer, checked prerequisites, a finite stop threshold and a separate estimate under a new item ID. [Proof-tool qualification](docs/implementation/completion-log.md#q19-qualify-existing-proof-tooling-and-one-reusable-component) · [Workflow and artifact comparison](docs/implementation/completion-log.md#q20-test-the-combined-language-and-production-artifact-goal)

These trials add no prerequisite to the current M7.1 realization route. A failed candidate closes the corresponding decision where its predicate permits rejection; it does not block the boot path or silently retire a mandatory proof.

<a id="q2-wire-parser"></a>

* [ ] **Q2 · Demonstrate one single-source lowering route on a wire parser**
  * **Use one operational source.** Extend Q2a's [ring descriptor check](tools/bedrock2-lowering/README.md#the-component) to a copy-once decoder with explicit bounds and error exits. Generate the imperative code reproducibly from M1.6's Rupicola and Bedrock2 environment, prove its relation to the source and regenerate after a source change. Keep the read-only header check as a control.
  * **Audit the memory boundary.** Prove how pointers, provenance, bounds, calls, external operations and failures cross from Bedrock2's word and byte memory into capability-bearing code. The [two exits](tools/bedrock2-lowering/README.md#the-two-device-arms) leave a choice between an unproved C printer and a verified RV32 target outside R-18-002. Q2b uses the contained purecap backend and must close the [Clight step](docs/spec.md#r-05-043) and the relation to Sail.
  * **Compare with manual refinement.** Measure generated code size, target cycles, peak storage, proof-build time, handwritten glue and regeneration effort. Stop if the bridge or backend costs more than the duplication it removes. Keep CompCert-C/VST as the default until the comparison displaces it.
  * **Done when** one useful decoder has a checked relation at every claimed boundary and executes on the target model. Q2a covers host generation, Q2b the device connection and Q2c the assignment and pricing of missing foundations. Keep constant time, resource bounds, robust preservation and hardware refinement at their respective owners. M1.6's higher-order supervision tree remains outside this subset. This work commissions no general Gallina compiler or collector.

  * [Q2d](docs/implementation/completion-log.md#q2d-execute-the-adapted-copy-once-descriptor-on-purecap-sail) exercises the generated staging and header functions together on the scalar target.
  * [ ] **Q2b · Choose the device path and close the relation to the Sail model** · 7.5 h, range 4.5–10.5 · X
    * **Start** with Q2a's parser, regenerated output and boundary audit, Q2c's [foundation assignments](docs/hardware/cheri-foundation-map.md#ownership-and-entry) and Q35c's Islaris receipt where available. **Own** the device path, target comparison and model execution. Freeze the layout, source, independent expected results and assumptions before adapting the proof. Keep contemporaneous baseline and repair costs for [HoldFast's parser comparison](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/workflow-contract.md#freeze-and-independence).
    * **Execute** the decoder against HoldFast's [descriptor cases](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/workflow-contract.md#p-composed-positive-client) on a disjoint private destination. Validate length against both extents before reading the source. Zero the entire destination even on invalid length. For an admitted length, copy the stable prefix once and validate only the private copy. A malformed header leaves the copied prefix and zero suffix. Restore ownership and preserve source and frame on every exit. Keep Q25ba separate. It leaves the destination untouched on a framing failure and can read payload bytes for both checksum and copy.
    * Reuse the [staged descriptor trial](tools/bedrock2-lowering/README.md#staged-descriptor-trial). It replaces the printer's integer-addressed loads with byte-pointer indexing for the target. Prove this mapping, the composition of the two generated functions, initialization and ownership at each exit, then complete the paired measurements against the manual route.
    * **Reuse** HoldFast's [byte bank and `prefix_law`](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/packet_resources.v) for the fill and copy in succession. First show that the selected byte projection satisfies `byte_law`. Prove the actual store order, initialization, permissions, bounded advance and tag effects against canonical Sail. Separate byte ranges can still share a tag granule. Use Q35l's laws only where their premises match and take any further checked instance from [Q25an](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25an) when available.
    * **Check** the parent's device predicate from the descriptor through the generated imperative code, actual Clight term and preamble to Sail. [Q35j](docs/assurance/c-semantics-bridge.md) states a stock Clight comparison and leaves the simulation open. **Join** M1.2f's backend, Q39's qualified producer and Q3b's selected evidence. Stop for a priced extension or rejection if a required connection exceeds the cell.
    * The route comparison reads Bedrock2's LiveVerif for joint AST-and-proof construction, and for primitive contracts and machine-code reasoning the pinned Katamaran lineage and the Islaris one, which is named by the register and by this cell and carries no gitlink, its terms reading BSD 2-Clause at the repository with the frozen artifact deposit beside it under different terms; Q35c, which owns [the unassigned proof map](docs/assurance/unassigned-proof-map.md)'s U-22, owns its pin and its locked-prover build. It selects only machinery connected to the exact Sail model under R-05-020 and R-05-023a: ordinary RISC-V lowering, an unproved C printer, a separate micro-Sail translation or an Isla trace alone closes no CHERI boundary. This is a bounded comparison within the existing route-choice budget, not a new port; Q2c assigns and prices any missing primitive, representation or semantic-connection work before its implementation opens. A future generic-library proposal may consume those checked artifacts under its own re-entry decision; Q3b owns the slice's implementation evidence.
    * **Use the pinned [verification strategy](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/verification-strategy.md#closest-matches-to-the-complete-workflow)** to compare DeepSEA's representation and Clight connection. For the memory instance, check the [capability-law survey](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/verification-strategy.md#capability-aware-and-parametric-verification) for memory-model-parametric execution and Morello-Cerise's encapsulation premises. Each reused result must apply to the selected Sail term.
    * Consult [VeriFFI](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/verification-strategy.md#research-that-changes-the-experiments) for Gallina/C representation and interface generation. Check [VST's environment and assumption constraints](THIRD-PARTY.md) before any import. Preserve the proof switch and R-05-163. These readings commission no extra port.
* [ ] **Q3 · Connect the existing assurance instruments to the slice**
  * Q3a supplies the narrowed-model property campaign. Reuse it; Q3b extends the existing oracle, mutation and proof workflow only over Q2b's changed slice. Q3c owns the missing protected-sequence fault-model specification and independent review. Functional slice checks can precede that review; fault claims cannot.
  * Close with a checked implementation-to-specification connection and an explicit account of assumptions and excluded physical faults. Differential and host SMT results remain evidence unless carried through the required trusted proof path. No additional fuzzing framework is commissioned.

  * [Q3d](docs/implementation/completion-log.md#q3d-check-generated-descriptor-cases-and-compiled-mutations) checks ordered accesses and outcomes in native C and on the scalar target.
  * [ ] **Q3b · Extend the instruments to the lowered slice and apply the reviewed fault model** · 12 h, range 7–17 · X
    * **Start** with Q3a's property campaign and the existing oracle, mutation and proof tools as Q2b's lowered slice becomes available. **Own** the functional relation, generated cases, mutation campaign and common-mode assessment for that slice. Share the source, configuration and image identities with Q2b.
    * **Execute** the [HoldFast descriptor cases](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/workflow-contract.md#expected-behavior-witnesses-and-mutations) against the independent FreeHold oracle. Use distinct source, destination and frame bytes. Check the ordered accesses as well as the result. Refuse a skipped fill, a wrong store and a second read of the external source after copying, even if the final status agrees. Use the [packet trace reader](tools/vos/holdfast_packet_memory.py#verify) as a pattern for repeated offsets. Derive the expected sequence from the descriptor operation.
    * **Check** that a compiled mutant fails the intended obligation. Separate stillborn cases, unrelated failures and survivors. A changed implementation or image needs renewed proof. Host comparisons supply supporting evidence. Reconstruct any SMT fact used in the theorem under R-05-017.
    * **Join** Q3c's independently reviewed fault model at the affected hardware boundary. Assess common-mode failures before adding or refusing redundant protection. Functional checks can start earlier. The canceled Q19c proposal supplies case designs only.
* [ ] **Q4 · Measure inference demand before adding supply**
  * Q4a supplies the measured dense host-inference stress comparator and target traffic budget (now an optional composition benchmark after `R-18-004a(vii)`'s retirement; main RAM budgets follow general-purpose computing headroom, optional plug-and-play `R-04-010b` modules keep weights off host memory, and **ternary quantization is recommended whenever LLMs are involved**). Q4b consumes those inputs alongside M6.6's target kernels and M6.8's fixed grant; it owns the remaining target verdict for optional host inference. Reuse the selected model, task and quality protocol unless a declared mismatch requires changing them.
  * Distinguish compute, traffic, resident storage and slot limits. Quantization earns a benefit only after quality and added computation are accounted for; host throughput supplies no target rate and no physical capacity.

  * [ ] **Q4b · Measure the target kernels against the fixed bandwidth grant** · 5 h, range 3–7 · X · after the M8a gate
    * **Research handoff:** The [inference handoff](docs/performance/inference-demand.md#research-handoff-to-unwritten-inference-proofs) and [finite rotation handoff](docs/performance/bonsai2-assessment.md#finite-rotation-proof-handoff) identify candidate arithmetic and attention comparisons. Select finite semantics, quality and traffic before attributing savings to a research result.
    * **Ternary research input (recommended optional-LLM regime):** the [PQ2_0, PTQ1_0 and BITCOS assessment](docs/performance/quantization-assessment.md) defines exact g128 packing baselines, proposed existing-RVV unpacking routes, complete traffic accounting and selection evidence for any optional LLM workload. Keep Q12's exact g64 artifact and original scales as a separate comparison alongside Q4a; changing scale groups is not a lossless packing saving. No paper speedup or new instruction is credited before the existing target and quality predicates are met.
    * **Clustering research input:** the [e-means and SuperEMeans assessment](docs/performance/e-means-assessment.md) retains few-epoch EMA clustering and ADSampling dimension-pruned training as candidates for centroid/codebook training only if a selected quantizer actually needs that operation. Use its [consumer-selection gate](docs/performance/e-means-assessment.md#consumer-selection-and-acceptance) before commissioning a separately priced training comparison, keeping exact versus pruned assignment, rotation/working-memory cost and cluster balance explicit; Q4b retains its finalized-model quality, traffic and target-rate verdict, with no savings inferred from clustering training speed.
    * **Model-selection input:** the [Bonsai 2 and Swift assessment](docs/performance/bonsai2-assessment.md) covers the 2B/4B/9B/27B family and experimental merged Swift Bonsai 2 files, retaining Q12's measured mobile baseline. Compare exact released artifacts, native packings and BITCOS with their required rotations and hybrid state; historical runtime-correction scores do not establish current merged-file quality. The [Muse Spark Open assessment](docs/performance/muse-spark-open-assessment.md) adds a larger-resource MoE candidate whose every-expert residency, routing, cache and quality costs need their own census. Independent post-training or ternarization needs a bounded, priced campaign and reviewed terms; no adapter transfer, token-saving multiplier, Muse ternary result or release-model replacement is assumed.
    * **Execute** the [intermediate placement comparison](docs/performance/intermediate-placement.md#optional-inference) on the selected Q4a path. Compare materialization, scratchpad reuse and register fusion through the consumer. Separate prompt reuse from batch-one generation and report infeasible arms. Prepare inputs while M6.6/M6.8 develop. Reuse the same observations in inference admission. Repeat host demand work only when the model, quality protocol or representation changes.
    * **Dispatch. Start:** Q4a's host demand report and its target traffic budget. **Owns:** the remaining target verdict, its limiting resource and a quality-acceptable target configuration. **Check:** the clause below. **Join:** M6.6's target kernels and M6.8's fixed bandwidth grant.
    * Measure M6.6's selected target operators and reconcile the complete [traffic and timing evidence](docs/performance/intermediate-placement.md#evidence-and-decision) with M6.8's fixed grant, using Q4a's host report as demand evidence. Close with the limiting resource and a quality-acceptable target configuration. A failed comparison is recorded and leaves the unmet target predicate open.
* [ ] **Q5 · Search static placements within the isolation rules**
  * Q5a supplies the exporter, finite enumeration and exact candidate check. Q5b runs them on the actual composed workload under Q1's limits; no second exporter, solver or admission path is needed.
  * Preserve ownership, alignment, representability, bank, lifetime and timing constraints. Compare unused reservation, image padding and admitted workload, and state the search result accurately: a feasible assignment is not an optimality proof, and a timeout is not infeasibility. Introduce a solver only after the existing enumeration exposes a coupled search it cannot usefully cover, and only in a shape Q27a's disposition admits; the exposed need is necessary and not sufficient.
  * Round uncertain physical costs conservatively. The exact search validator supplies development evidence and preserves every required admission proof obligation.

  * [ ] **Q5b · Compare the found placement on the admitted workload** · 5 h, range 3–7 · I
    * **Export coverage:** the [placement exporter repair](docs/implementation/completion-log.md#placement-export-coverage) closes F-515. The actual composed workload and its product limits remain required for comparison.
    * **Structural candidate:** the [recognized two-stack subset](docs/implementation/portable-memory-planner.md#recognized-bipartite-crossing-candidate) reuses the existing bipartite-crossing construction behind the portable checker's retained baseline. Its bounded eligibility/span corpus supplies research evidence; the actual roster, target constraints and this item's product comparison remain required.
    * **CSV refusal controls:** MiniMalloc input and output share the pinned column validator, refusing duplicate offsets, synonymous-column collisions, unknown or missing columns and malformed record widths. Accepted append/replace roundtrips preserve original fields and inclusive lifetime/gap endpoints. These adapter controls supply no actual-roster comparison.
    * **Portable boundary:** the [host planner and adapters](docs/implementation/portable-memory-planner.md) retain a checked baseline, validate candidate placements and expose finite optimization evidence and bounded contract extraction. The command refuses input files and explicit search, certification or replay controls its selected action cannot consume, so `solve` cannot silently discard a supplied baseline and `check` cannot ignore requested certification. Desktop/service demonstrations are research inputs; this item still requires the actual roster, target constraints and product comparison. External solver admission remains subject to R-05-104 and R-05-105, and to the arm Q27a records.
    * **Literature disposition:** the [static-memory adoption map](docs/implementation/static-memory/literature.md) binds each relevant allocation, certificate and reusable-capacity idea to an implementation, proof boundary, policy disposition or concrete remaining premise. The optional portable LRAT experiment grounds no admitted claim under R-05-011b and does not reopen Q27a's disposition; idealloc proposals still pass the existing placement checks. Source-to-contract refinement, target reuse and the actual-roster comparison remain required.
    * **Research inputs:** the [static-memory experiments](docs/implementation/static-memory/experiments.md) supply a scoped baseline, synthetic byte ledger and small-instance oracle comparison. They reuse Q5a's exporter for its witness bridge and leave the actual-roster comparison and this item's acceptance predicate open. The [survey handoff](docs/background/static-memory-research.md#survey-handoff-to-unfinished-proofs) connects placement, prefix accounting, structural, phase-reuse and reclamation research to their remaining proof owners; no external ratio or finite experiment replaces those joins. The [placement handoff](docs/implementation/placement-search.md#8-research-handoff-for-future-placement-proofs) treats eleven-square packing as a witness/exclusion proof-method example, with no address-placement ratio, native-trust exception or new optimality deliverable for this comparison.
    * **Execute:** Feed M7.1's roster to Q5a's exporter and exact checker, reusing its enumeration before considering a solver. Analyze placement alongside M7.2/M7.3 on the same revision. Preserve the existing assignment when no checked improvement is found.
    * **Dispatch. Start:** Q5a's exporter, exact checker and enumeration; the three reading bullets above are research inputs that settle no acceptance clause. **Owns:** the actual-roster comparison and its improvement-or-no-improvement report. **Check:** the clause below, against the standing assignment. **Join:** M7.1's composed roster and Q1's product limits.
    * Compare checked candidate placements with the standing assignment for M7.1's composed roster under Q1's product limits. Report an improvement or the bounded search's failure to find one; charge no capacity gain for tighter packing of Q5a's witness alone.
* [ ] **Q6 · Compare memory topologies on one workload**
  * [ ] **Q6b · Complete the workload and topology comparison** · 13 h, range 8–18 · X · after the M8a gate
    * **Start:** Q6a's recorded supply verdict and the complete M7.1/Q5b workload as it becomes available. **Owns:** the candidate traffic/interface accounting and topology/address-growth comparison below. **Check:** Q6's full Done-when predicate; an adverse supply verdict is retained while the product owner decides its route, not bypassed. **Join:** R5 and Q10. The 8–18 h range and Q6a's 2–6 h partition Q6's former 10–24 h allowance; no savings or additional lab capacity are inferred.
  * **Authorable comparison:** [The topology comparison](docs/hardware/memory-topology-comparison.md) accounts for monolithic, per-island and replaceable bulk candidates on one declared demand basis, including interfaces, proof boundaries and supply floors. No qualified supplier coefficients choose a winner. Public-only weight storage is an explicit register proposal, not an adopted memory tier.
  * **Execute:** Screen candidates first with the landed demand and placement evidence and available supply bounds. Reject infeasible candidates before simulator setup. Split traffic/interface accounting from physical-supply inquiry, then join on one workload. Reuse R4's measurand contract, pass the selected requirements to R5 and consume any already available measurements; this comparison does not wait for R5 qualification.
  * **Dispatch:** Q6a owns the early supply screen; Q6b owns the three-candidate comparison, the public-weight candidate's interface and buffering specification, and the topology decision, with the address-growth act raised rather than taken. The Done-when clause below closes Q6b and the parent; R5 consumes the exchange the Execute bullet above states.
  * **Compare three candidates on the general-purpose workload each actually satisfies** (`R-18-004a(vii)` retired so no mandatory resident LLM is required, while `R-18-004b`'s `>= 4 GB` general-purpose headroom remains the target): a qualified single-latency-class configuration (evaluating both a smaller appliance footprint and the near-term + long-horizon one-class routes in [Evaluated Architectural Alternatives](docs/background/architectural-alternatives.md#single-latency-class-high-capacity-sram-the-holy-grail-re-opening-one-class-all-sram-realizations)—prioritizing `858 mm²` full-field and `~1,600 mm²` reticle-stitched monolithic planar 6T SRAM, commercial `F2F` 3D hybrid-bonded passive 6T SRAM under a scoped `R-15-162` amendment preserving `IRIS`, and `2–5 ns` crystalline-`In₂O₃` `2T0C` single-tier collapse, alongside FEOL-before-Cu sequential-3D crystalline 6T SRAM under R-17-061a, hybrid FEOL-Si-latch + BEOL-IGZO-pass-gate 6T SRAM, and `4T2R`/`6N` oxide static latches with active RC-recovery caveats), the two-class configuration R-15-247 states, and SRAM beside an explicit public-weight store.
  * Physical heterogeneity does not imply runtime migration. Any SRAM/DRAM comparator uses an explicit placement and controller policy; charge its refresh, row-buffer, disturbance and external-interface obligations without inventing a reactive placement mechanism. This clarifies the existing comparison and adds no fourth implementation project.
  * Physical-supply claims record the process, preparation, achieved optical resolution, resolved structures and complementary electrical evidence. An IRIS macro-level observation cannot establish individual bitcell or transistor correspondence against RTL, and evidence from a different process cannot qualify the proposed stack. This is assessment of supplied evidence; new characterization campaigns require separately priced work.
  * **Z2RAM supply lead.** Use the dated supply screen to assess whether Nagare's oxide-memory process can deposit complete decks above the proposed logic and SRAM on one die. The separately bonded memory-die route falls outside R-15-162. Require a supported process and specimen route, usable payload and sustained fixed-grant bandwidth before crediting it in the Q6b comparison or Q10 product decision. [Public supply screen](docs/hardware/memory-supply-screen.md#z2ram-process-and-supply)
  * **For the public-weight candidate, stream bounded chunks authenticated against a trusted model identity**, keep authority-bearing state and the verification buffers local, import neither executable authority nor external capability tags, and specify buffering, the integrity-failure behaviour and the physical requester interface.
  * **Account for link bandwidth, verification throughput, scratch buffers, loading time, storage energy and visible access patterns.** Public weights do not make prompt-dependent sparse accesses public, and an external device can deny service, so no hard delivery is promised without a separately justified bound.
  * **Use supplied or measured physical coefficients**, ECC, tags where needed, periphery, routing, refresh, repair and thermal corners included, and ask a foundry or macro provider for realizable supply rather than literature cell density. R-15-247m wants the measured macro and R-17-063b books the stack as an offering of no foundry; R4 states the second class's architecture ahead of this comparison, as the definition of the candidate it weighs, and R5 is where the qualification evidence lands, which this comparison precedes.
  * **Decide the topology and the address-growth story while the format is undeployed.** R-15-007d freezes the width at the profile and stored authority is what makes the freeze permanent, so the decision is taken before a deployed population turns it into a migration; explicit block storage need not be mapped into the capability address space, and wider load and store addressing is a separate decision, a register act this item raises and does not take.
  * **Done when** the candidates are compared on useful workload, total resources, implementation maturity and physical threat claims, and the selected product has a credible supply path; a capacity-only winner that cannot deliver the required bandwidth loses. Ramulator2 serves a conventional-DRAM alternative and OpenRAM an SRAM macro exploration under a suitable technology setup, both conditionally: neither supplies or qualifies the proposed oxide-semiconductor stack, Ramulator's default out-of-order front end, cache and dynamic scheduling are not a model of this machine, so the trace and the controller policy are supplied, and an OpenRAM model in another process is not a scaled prediction of this one. The strongest route to much more physical storage changes the one-die realization (R-15-162) and its absence of an external memory bus, can expand accessible model data without widening directly addressable RAM, and may make a larger model possible while making each token slower.
* [ ] **Q8 · Accelerate only a measured bottleneck** · 17 h, range 10–24 · X · after the M8a gate
  * **Execute** one supported static transform on one measured target hotspot. When intermediate traffic binds, run the [matched placement trial](docs/performance/intermediate-placement.md#matched-schedules) through the last consumer. The [V-class video path](docs/performance/intermediate-placement.md#laptop-video) is a first-release candidate. Retain a change only on the declared quality, resource and timing comparison. M1.3 owns compiler changes and M10 owns datapath realization.
  * **Dispatch. Start:** M7.1's composed image and one measured target hotspot profiled over it. **Owns:** the profile, the static-transform trial and the bounded hardware comparison for that one hotspot. **Check:** the Done-when clause below. **Join:** M1.3 and M10, the owners the Execute bullet above assigns an accepted change to.
  * **Profile the target path before any new core mechanism**, separating front-end issue, pointer dependencies, bank stalls, memory traffic, vector utilization and masked-crypto throughput, over the composed image M7.1 boots.
  * **Try the static improvements first**: layout, loop transformations, bounded tiling, supported vector lowering and the fusion the profile already admits, with code size and working set measured beside cycles, before evaluating the profiled microarchitectural and M-class candidates recorded in [Evaluated Architectural Alternatives](docs/background/architectural-alternatives.md#m-class-matrix-architecture-and-the-20252026-risc-v-matrix-tracks-ime-vme-ame) (including M-class IME/VME/AME evaluation with `OCP MX` block-scale accumulation across multimedia 2D transforms, 3D graphics/gaming tile and denoising kernels, database/erasure-coding operations, and resident local AI, alongside DSE sizing of the normatively adopted zero-cost pipeline and SRAM mechanisms — `R-15-007i` register-file shadow `(base, top)` bounds wires, `R-15-007q` `cloadtags` data-sense-amp gating, `R-15-015` non-blocking *stall-on-use* load scoreboarding and store-buffer 256-bit codeword coalescing, `R-15-023` early Fetch/Decode branch and `cjalr` resolution, `R-15-036a` bundle geometry and permanent dictionary, `R-15-085a` intra-partition XOR sub-bank skewing, `R-15-165` multi-bundle static loop buffering, and `R-15-181` full-codeword direct ECC writes — and the remaining candidate trade-offs such as short-pipe `VL=1` / `Zfinx` scalar FP, coarse bank-relocation LUTs, and core-synchronous `cbo.copy`).
  * **For a media or arithmetic hotspot that remains, compare a bounded verified hardware operation with the strongest feasible software schedule.** Give both arms the same placement opportunities. Include state, data movement, reset, authority, applicable constant-time obligations and proof maintenance.
  * A texture interpolation or decompression hotspot may nominate a core-issued operation over already loaded registers. Try supported RVV lowering and fusion first; keep addressing and capability checks on the ordinary path, state exact arithmetic and timing, and import neither an autonomous sampler nor Larrabee's measured multiplier. This is a candidate within the selected hotspot, not another accelerator workstream.
  * **Reuse the Ara, Gemmini and OpenTitan material [THIRD-PARTY.md](THIRD-PARTY.md) already names** where it fits, assuming nothing about an imported block's bus, DMA, timing or verification contract carrying over unchanged.
  * **Done when** the composed workload improves at acceptable quality and energy without breaking its timing and protection contracts, each architectural alternative in an estimate scenario of its own and the current-design baseline unmodified. The gain is potentially large on the accelerated fraction and not a scalar uplift; many optimizations and accelerator families are already assumed in the estimates, so implementing one realizes a budgeted benefit rather than earning it again, and a codec accelerator is not a shortcut merely because fixed-function hardware is admissible.
* [ ] **Q9 · Restore compatibility and local autonomy selectively**
  * `Q9-i` formalizes all nine explicit-authority editor/builder operations, `R-02-008` same-generation native execution refusal, all eight `R-08-046` bounded pools, the six-state member lifecycle, complete `ProofCache` identity keying, epoch non-wrap, diagnostic truncation markers, and `R-12-020` external-authenticator decline in [CompatibilityWorkflow.v](proofs/CompatibilityWorkflow.v) and delivers the bounded GC-free C17 job service (`components/compat-workflow/`) under ASan/UBSan and compiled mutation controls; `Q9-ii` retains live successor-generation target integration, turnaround measurement on local vs. remote composer paths, and policy approvals.
  * [ ] **Q9-ii · Execute live successor-generation prototype and measure turnaround** · 9 h, range 5–13 · X · after the M8a gate
    * **Authorable workflow contract:** [The compatibility contract](docs/implementation/contracts/compatibility.md) gives the Zed edit/build/test workflow concrete grant/refusal, generation, resource and local/remote dependency boundaries. Same-generation arbitrary native execution is refused; the admitted workflow builds, proves and boots the next generation. The executable two-generation prototype and comparable target turnaround remain open.
    * **Execute:** Select one blocked workflow and its smallest explicit-authority interface. Prototype bounded data handling before expanding admission or device scope. Reuse the generation-service measurements and existing protocol libraries as comparators; stop a compatibility branch that cannot meet its stated resource or authority contract.
    * **Dispatch. Start:** landed `Q9-i` (`CompatibilityWorkflow.v`, `components/compat-workflow/`), one named blocked application or workflow, read against R-02-008's generation boundary and R-12-020's exclusion. **Owns:** live two-generation workflow execution, turnaround measurements, and required policy approvals. **Check:** the Done-when clause below. **Join:** M1.10, M6.10 and Q26 define the resident toolchain boundary this item weighs workflows against rather than a producer it waits on.
    * **Pick an actual blocked application or workflow before defining compatibility**, and try a small explicit-authority API subset rather than a POSIX personality.
    * **The native test cycle keeps the generation boundary.** R-13-027 makes the toolchain resident and R-18-004e puts it in the first release; M1.10, M6.10 and Q26 carry native self-build. R-14-013e gives ordinary Wasm app development a same-session build and launch path in an existing elastic host, while Q9's selected native test binary still requires successor-generation admission and boot. The two workflows are measured separately.
    * **Consider a confined external-authenticator client** with bounded protocol handling and no arbitrary DMA, against R-12-020's exclusion, stating that the key's credential behaviour stays an external trust dependency even where it cannot compromise platform isolation.
    * **Measure native generation turnaround on both paths, the device's own and a remote composer's**, R-13-001a making every native install a generation and R-13-027 making the local path the default; also measure the same-session Wasm build, validation and launch path under R-14-013e. Identical artifacts and proof results are cached only by complete dependency identity and invalidated when semantics, configuration or assumptions change, and no cache bypasses a required check.
    * **Done when** a named workflow works within an explicit capability, resource and trust contract, with the policy changes it needs approved, and no speculative compatibility layer is built before a consumer exists. The gain is usability and code reuse more than processor performance; local development, protocol support and autonomy add work first, reuse may repay it, and the authenticator decision strengthens no threat model by itself.

<a id="supply-decision"></a>

* [ ] **Q10 · Choose the product the slice demonstrates**
  * [Q10-i](docs/implementation/completion-log.md#q10-i-review-the-process-and-macro-delivery-path) rejected the NanoIC kit as a fabrication route. Overall supply remains undecided. The product owner retains the [scope choices](docs/hardware/memory-supply-screen.md#5-q10-disposition-and-acceptance-review). Reopen on new evidence against the [provider and specimen requirements](docs/hardware/memory-supply-screen.md#4-unresolved-evidence-and-owners) before broad laptop implementation.
  * [ ] **Q10-ii · Decide the product on the integrated workload** · 15 h, range 10–20 · I · after the M8a gate
    * **Execute:** Consume Q10-i's decision and M7.1/R3's accepted image, roster and boot evidence. Prepare product and adverse-condition cases alongside integration, share captures where predicates permit, and return component defects to their owners. Close only the additional usefulness, resource and physical-feasibility decision here.
    * **Dispatch. Start:** the product and adverse-condition cases the bullets below enumerate, authorable alongside M7.1 and R3's integration. **Owns:** the additional usefulness, resource and physical-feasibility decision, and the scope arms if the simultaneous laptop floor does not close. **Check:** the Done-when clause below. **Join:** M7.1's and R3's accepted image, roster and boot evidence.
    * **Use the image and harness M7.1 and R3 own** to demonstrate bounded input, capability transfer, a persistent operation, controlled failure and restart. Add only product cases absent from their campaigns, and assign any missing executable member to its component owner before extending the roster. The same device binary is compared across Sail and RTL; this item builds no second boot stack.
    * **Exercise adverse but ordinary conditions**: simultaneous work, full pools, an interrupted update, an install with nothing reachable and one whose roster names an object the store lacks, thermal limits, and recovery inside the declared fault model.
    * **Revise scope explicitly if the simultaneous seven-active-member laptop floor does not close on credible resources.** A smaller all-SRAM appliance or a host-executed model can each be a useful deliverable, and neither satisfies an unchanged laptop claim under R-18-004a and `R-18-004b`'s general-purpose capacity floor; which is wanted is the product's owner's call, and this item states the arms and their forfeits rather than taking one.
    * **Done when** useful behaviour, implementation correspondence, resource accounting and physical feasibility meet at one configuration. A host product is a different assurance scope, its host and runtime becoming dependencies, and not an optimized-binary shortcut to the original theorem. A production laptop additionally requires the [Q50 release evidence](#production-security-qualification).

* [ ] **Q22 · Qualify the architectural assurance boundaries**
  * These bounded assessments make the current contracts executable or decidable at their stated scope. They neither close a production theorem nor add a subsystem to the M8a roster. Their consumers must retain every normative obligation; a missing implementation or proof receives a separately priced child at entry before a stronger claim can land.
  * [ ] **Q22e · Evaluate store-buffer deletion against phase service** · 10 h, range 6–14 · X · when schedule and qualified memory inputs exist
    * **Input refusal controls:** Raw phase contracts refuse duplicate JSON fields before acceptance or completion exploration, and direct predicate calls refuse numeric aliases in cycle and index operands. Integer contracts preserve their acceptance and drain decisions; actual schedule correspondence and qualified target costs remain open.
    * **Authorable comparison:** [The store-buffer comparison](docs/implementation/comparisons/store-buffer.md) and phase-service fixtures preserve attained and refuted demand cases, including joint same-bank and final-cycle occupancy. The [executable preparation](docs/implementation/phase-service/prerequisite-contract.md) supplies named schedule/resource extraction, completion-order and quiescent-drain analysis, and conservative workload/area/power cost arithmetic. Receipts bind input bytes; unsupported fields and stale resources are refused. These instruments check declared finite inputs, with actual schedule correspondence, ordering refinement and qualified costs still owed. Arbitrary-stream zero-wait deletion is closed on every second-class bank and every multi-domain island; a single-domain first-class island still turns on a qualified single-cycle occupancy or a checked arrival restriction. The [boundary contract](docs/implementation/phase-service/boundary-contract.md) resolves the unbuffered second-class baseline and repairs admission to include context and complete timer residency. The [stalled-transition contract](docs/implementation/phase-service/stall-contract.md) specifies, and `phase-stall` carries over synthetic fixtures, the instrument the cost branch lacked, a bounded stall cost over declared per-hart programs with its cost join, and the [mode-transition extension](docs/implementation/phase-service/mode-contract.md) extends the finite model to declared modes and transitions; the second records two register acts owed to their owners, R-11-018 fixing no exit instant of the source schedule for an edge, and no entry stating whether a mode change is a visit of R-11-009's partition-switch boundary or whether the mode-transition budget enters this comparison. Synthetic acceptance does not close this item.
    * **Execute:** Compare the buffered baseline with a candidate using actual issue restrictions and per-phase or interval service bounds for every core/memory-class pair. The `[2, 0]` grant counterexample must defeat an average-only admission test. Two jointly permitted requests to a bank with one available grant must defeat separate per-request acceptance checks: all requests need one legal simultaneous arbiter transition, or a checked restriction excluding their coincidence. A final-cycle write occupying its bank through the next cycle must defeat a frame witness that resets occupancy at the wrap: carry reachable resource state across frames and establish transition closure. Include bank conflicts, write occupancy, refresh, completion/visibility ordering, residual pipeline drain and whole-workload WCET, area and power.
    * **Dispatch. Start:** the emitted schedule and the qualified memory inputs the header names, at the seam the available-evidence bullet below states. A comparison including second-class stores uses R-15-015b's ordered unbuffered baseline and R-15-218's SRAM-only buffer drain. It also requires qualified bounds for their separate service and R-07-040's complete timer residency, including service after timer expiry under the actual schedule. Neither a placeholder coefficient nor treating second-class memory as device space supplies those bounds. **Owns:** the bounded deletion comparison against the buffered baseline. **Check:** `python tools/run.py phase-service --json`, the `phase-evaluate` join over the extracted schedule, resources and costs, and `phase-stall` over the declared programs, then the Done-when clause below. **Join:** R1b and the later refinement owner, on the re-pricing the Done-when clause below states.
    * **Available evidence:** `python tools/run.py phase-service --json` checks synthetic joint acceptance to reachable-state closure, emits failing traces across frame wrap, and exercises passing restricted-arrival and independent-bank cases. Explicit bank refresh reservations reject arrivals during refresh and refresh starting before an earlier write or refresh completes, including across frame wrap; quiet-window and unaffected-bank cases pass. A fabric path stated per bank carries requests in flight across frames: a shorter path to a later bank is refused as one hart's acceptance-order inversion, a request that finds its bank taken on arrival as a fabric queue, and a closed set reports in-flight time to bank acceptance. The opt-in completion analysis separately checks completion order and total issued-operation drain; the physical pipeline bound the switch-side saving subtracts remains a qualification input. The receipt reads the composition's own `qualified` and `frozen` flags and names what keeps the comparison open, and `--contract FILE` is the seam an emitted schedule and qualified resources are mapped into. [The alternatives entry](docs/background/architectural-alternatives.md#delete-the-store-buffer-sequential-consistency-by-absence-distinguished-from-buffer-retained-sc) records what the register decides ahead of any coefficient: the zero-wait branch is closed on every second-class bank and on every island hosting more than one domain, and on a single-domain first-class island it turns on a qualified single-cycle occupancy or a checked arrival restriction, so what the inputs decide is the cost branch. A `phase-schedule-v2` declaration checks a declared set of modes and the transitions between them as one reachable product under the [mode-transition extension](docs/implementation/phase-service/mode-contract.md): a switch carries occupancy, maintenance and flights unchanged, every acceptance and completion refutation is shown across a switch, a closed companion takes every declared transition, and a single-mode declaration reproduces the v1 contract byte for byte. `python tools/run.py phase-stall PROGRAM RESOURCES --json` expands declared per-hart slot programs into the contract, explores them under a queue-less stall semantics with a maximal arbiter, and reports per-slot stall maxima, boundary-outstanding residency and drain to completion; `--costs` joins those bounds against declared stall, trap-per-switch and drain intervals, and the hand-computed fixtures under `phase-service/program-examples/` hold the contract's worked numbers. Actual arbiter correspondence, actual mode changes with their instant, dwell and cost, and the target cost comparison remain open.
    * **Done when:** the declared workload and schedule either satisfy the full deletion predicate or yield a reasoned refusal. Unknown coefficients yield an open result. This cell buys the bounded DSE comparison; R1b and the later refinement owner must re-price any adopted datapath, profile and proof changes before implementation. No average throughput credit becomes a zero-wait claim.

* [ ] **Q23 · Wire the ensemble instantiation**
  * **Commissioning:** the remaining implementation is an unfunded product option. A named product need, complete prerequisite and acquisition costs, an independently reviewed acceptance predicate and a budget decision are required before dispatch. Its retained estimate remains in the option portfolio; deferral supplies no labor saving and no first-release dependency.
  * An ensemble links whole single-die machines under R-02-003a and R-15-228b through R-15-228e. R-02-003a names the artifacts required for ensemble admission. Q23e supplies the traffic demand for the schedule. Ensemble work is outside M8a and the first-release floor. The reviewed scope covers one crypto-core compartment per member and rates within its authenticated-encryption budget. An ensemble-level transactor, health gate, or physical link qualification would need separate scope. The Q23a review covers the architecture decision. Each open child still needs its own reviewed contract and acceptance predicate.
  * **Session work before commissioning:** Q23c supplies the bounded reference model. Assign scope, acceptance and estimates for the [open ensemble session obligations](docs/assurance/session-binding-qualification.md#separately-owned-model-theorem-and-foundation-work), including protocol realization, the session theorem and implementation correspondence. U-20 owns proof-foundation qualification. M6.9's allowance covers TLS.
  * **Session progress comparison:** [Welder](docs/assurance/proof-reuse/systems.md#sys-welder-compositional-reconciliation) motivates explicit progress premises for each dependent phase. Advancement needs an authenticated step eligible in the current phase and slot. A displaced step, failed establishment or missed visit tests that premise. The commissioned proof must derive its bound from the admitted link and service windows.
  * [ ] **Q23d · Emit the ensemble schedule and admit it** · 14 h, range 8–20 · I · unfunded option
    * **Research handoff:** The [schedule-synthesis handoff](docs/implementation/contracts/schedule-record.md#research-handoff-for-schedule-synthesis) connects pinwheel and coloring leads to the emitter/resource correspondence. [No-wait interval coloring](docs/implementation/contracts/schedule-record.md#no-wait-synthesis-for-line-topologies) is an offline candidate for a matching line segment. Check its decoded slots, guard bands and crypto service through admission. Use [VeriRT's timed trace comparison](docs/assurance/proof-reuse/systems.md#sys-verirt-timed-distributed-refinement) to relate send and accept or refusal for one declared link hop with the local skew and service evidence. [Communication handoff](docs/assurance/proof-reuse/protocols.md#research-handoff-for-future-communication-proofs)
    * **Statement checkpoint:** [EnsembleSchedule.v](proofs/EnsembleSchedule.v) extends CyclicExecutive with paired-link, guard, leap and chain predicates. Its qualification connects the attested derived skew to a separate measured observation and refuses an asserted replacement. [The contract](docs/implementation/contracts/service-authoring.md#4-ensemble-schedule-statement-and-emission) retains the one-act emitter, recurring-table correspondence, actual digest/devicetree/origin-store and measured-traffic joins.
    * **Start:** R-11-017a, R-15-196a, R-15-228d, [CyclicExecutive.v](proofs/CyclicExecutive.v)'s schedule-table record, R-11-014a's frame offsets, the frame synthesizer the M6 series lands and Q23b's constants. **Owns:** the fourth output as a field of the admission artifact's statement and of the composition tool's emission: per link the send and receive slots, the frame length, the guard band and the leap slot with its cadence, the leap slot reserved as an idle window on every core of the member at the same absolute instant and placed after the crypto core's slot that verifies the frame it reads, the leader tree, the declared oscillator tolerance and the derived skew bound as attested devicetree constants, and the digest of each link's table entered beside them for the session to bind (R-12-015d); the composer's self-check that the two views of one link agree; the check that cadence times tolerance lies inside the guard band; and the R-11-014b chain term over a link hop. **Check:** a seeded disagreement between the two views of one link is refused at emission; a guard band below the skew bound plus the latency bound fails; a leap cadence outside the band fails; a leap slot that does not cover every core, or that precedes the verifying slot, fails; a chain bound across a link is derived and never asserted; `python tools/run.py proofs` on the extended record. **Join:** Q23e's per-step traffic table is an input; row 11's four outputs are the record's fields.
    * **Execute:** extend the existing schedule emitter and the existing record rather than authoring a second of either; the link is one more device window with a TDM grant and one more chain hop, and the leap is a kernel-owned idle slot between rotations, never a PLL retune (R-15-195) and never a partition's slot. **Done when:** one composition act emits every member's artifact and the ensemble schedule, a seeded disagreement, a seeded narrow guard band and a seeded unadmitted link task are each refused by name, and the skew bound is derived from declared operands.
  * [ ] **Q23g · Realize the ensemble link endpoint in Kami/Kôika with its absence predicate and measure a two-member pair** · 30 h, range 20–40 · I · unfunded option
    * **Research handoff:** The [unselected-code handoff](docs/hardware/ensemble-link-contract.md#research-handoff-for-the-unselected-code) routes coding advances to the actual family, finite decoder and endpoint proof boundaries; a list-decoding or workspace theorem alone meets none of the selection predicate.
    * **Start:** Q23b's register description, R-15-228c, R-15-228e, R-15-206's two shapes, R-15-092's authoring route, R-15-102's structural predicate, the fabric-side window register R-15-208 states and R-15-196a's declared bound. **Owns:** the endpoint block (the two engines with their encoder and decoder stages, the slot timer, the arrival-phase register and the line-interface contract with its per-epoch frozen equalization), the frame-origin register in the clock spine with its one write path from the boot core kernel's capability-checked store and the predicate that no other path reaches it (R-15-196a), its absence predicate over rows A-18 through A-21, its RTL ⊑ Sail surface as one more device window, the provenance record's rows re-bound from the third kind to the block's own build, and the two-member measurement R-02-003a's fifth artifact names: the skew between two members' origins over a declared interval on two FPGA instances of the R-18-005 scalar class carrying the block, the decoder's fixed latency and the frame latency constants entered in the devicetree fixture, each taken with its predicate and revision. **Check:** the structural predicate checks in the prover over the block's term; the block's Sail device model refines under the existing device-window lemma (R-15-208a); the figures enter the devicetree fixture the contract names and `python tools/check.py` holds the fixture's ids. **Join:** an RTL-chain item beside the capability-checked DMA engines R-18-005 stages last; R-17-025a's criterion cites the measurement.
    * **Execute:** the block is the scanout engine's shape with a second engine, a timer and two code stages; author no parser and no cipher in it. Measure on the FPGA pair only; no silicon figure is claimed, and a pair whose skew exceeds the bound is a finding against the bound or the leap cadence, recorded and never a reason to leap more often. **Done when:** the predicate refuses a seeded retry buffer, a seeded credit counter, a seeded arbiter, a seeded phase accumulator, a seeded second write path to the frame-origin register and a seeded leap from a landing the crypto core has not verified, each by name, and the three constants exist with their conditions or a finding stands.

  * [ ] **Q23h · Measure ensemble crypto costs and admit a concrete rate** · 6 h, range 4–8 · I · unfunded option
    * **Research handoff:** Use the [communication comparison](docs/assurance/proof-reuse/protocols.md#research-handoff-for-future-communication-proofs) only for a matching topology and workload. Charge complete authenticated, padded and scheduled traffic before changing a rate claim.
    * **Start:** Q23e's static traffic artifact, a qualified executable crypto path, the actual frame geometry and a reviewed measurement recipe. **Owns:** the crypto-cost measurement and its input-bound report, followed by the rate-admission calculation over the accepted schedule. This estimate covers qualification of existing producers, not implementing a cipher, endpoint or schedule emitter; missing producers remain prerequisites with their existing owners.
    * **Check:** record executable/configuration identities, timing units, operating point, frame size, sample procedure and the bound used for admission. Measure authenticated encryption and decryption over the admitted payload sizes, account for session establishment/rekey and authenticated idle/control frames, and include refusal/error paths that consume the reserved budget. Neither static byte arithmetic nor host timings substituted for device cost close this clause.
    * **Join:** Q23d's emitted crypto share, slot period and guard band, Q23g's qualified endpoint costs and measured pair, and M6.8's admitted bank grants. Charge every direction and frame against the same composition, including non-payload traffic, and report the minimum rate admitted by the bank, link and crypto constraints with all operands traceable to their producers. A seeded crypto over-budget schedule must be refused. **Done when:** a reproducible report carries both the measured costs and a concrete admitted rate, or a measured refusal against a declared candidate composition; absent measurements or symbolic operands leave this item open. Q23d may prepare its emitter before these measurements exist, but its target admission consumes them.

<a id="q24-qualify-immutable-inference-modules"></a>

* [ ] **Q24 · Qualify immutable inference modules**
  * **Commissioning:** the remaining implementation is an unfunded product option. A named product need, complete prerequisite and acquisition costs, an independently reviewed acceptance predicate and a budget decision are required before dispatch. Its retained estimate remains in the option portfolio; deferral supplies no labor saving and no first-release dependency.
  * R-04-010b and R-12-085f admit an optional Taalas-style plug-and-play immutable module through the complete module gates as the dedicated hardware option for local LLMs (ternary quantization recommended when LLMs are composed, keeping main RAM free for general-purpose workloads now that `R-18-004a(vii)` is retired); no card, production theorem or measured benefit is credited by the design decision. The children below own bounded contract, admission, containment, circuit, physical and product work. Desktop and server qualification comes first; a smaller mobile module needs its own physical and workload evidence. No child gates M8a or supplies R-18-004a's first-release floor, and optional on-die R-12-085 and remote inference remain available under their existing rules. The estimates exclude fabrication, packaging development, a new proof kernel and full frontier-model circuit proofs; before a consumer needs any such missing artifact, its owner and separate estimate are entered here and its acceptance predicate lands. A prototype or an incomplete security proof cannot admit a production card. The complete interface, crypto, resource-bound and state-separation contract is the admission minimum; a whole-model functional claim additionally owes its complete graph proof under R-12-085l.
  * [ ] **Q24b · Qualify a reproducible model and its immutable build closure** · 18 h, range 10–26 · X · unfunded option
    * **Start:** Q24a's graph and format contract, the inference-demand instrument, and a released small dense model with accessible construction artifacts. **Owns:** a content-addressed closure for weights, graph, tokenizer, quantization, rounding, overflow and sampling rules, build tools and circuit outputs, plus provenance, licence and reproducibility records. Begin with a tiny dense transformer; compare OLMo, Olmo or Apertus only when the exact released artifacts fit the consumer. Future model names confer no selection, licence or availability claim. **Check:** an independent rebuild reproduces the declared outputs or records the exact unresolved seam; generated arithmetic cases decide the declared format, and mutations of weights, tokenizer, quantization and graph change the admitted identity. **Join:** Q24c binds the closure; Q24e consumes its exact arithmetic; Q24h measures the qualified artifact.
    * **Execute:** read each selected upstream's own terms and dependency closure at incorporation, including restrictions beyond weight access. Record training code, data provenance, checkpoints and reproduction evidence separately from weight availability; none establishes benign learned behavior. **Done when:** one candidate has a reproducible identity and admissible terms, or a decisive refusal with the failed predicate; a larger model starts only after its own resource and proof scope is priced.
  * [ ] **Q24c · Check proof packages and bind a unit to a fresh session** · 24 h, range 16–32 · I · unfunded option
    * **Contract and statement checkpoint:** [ModuleAdmission.v](proofs/ModuleAdmission.v) separates bounded design admission under a trusted kernel receipt from authenticated insertion into a finite unit set, binds the complete session context and records freshness against replay. [The companion contract](docs/hardware/immutable-module-admission.md) names the protected issuer, kernel, identity and reset premises. Canonical byte formats are stated; the derived parser, the actual checking/crypto implementations and physical binding remain open.
    * **Format source result:** [ModuleFormats.v](proofs/ModuleFormats.v) fixes one canonical byte encoding for ModuleAdmission.v's manifest record and for the proof-certificate container that carries it. A total serializer and a total parser over byte lists are proved both ways, so each value has exactly one admissible encoding in R-05-051a's sense and a non-canonical length form is a decode failure rather than a normalization, with R-05-051b's no-slack rule carried by one pinned minimal digit form. Every maximum is a field of its bounds record, and refusals compute for malformed bytes, over-budget lengths, a trailing byte, a non-canonical length form, a subject naming another design or model, and an assumption outside the permitted list. The encoded-admission theorem answers R-12-085g's canonical half only: identities are opaque bounded numerals, so nothing here is content-addressed. `run.py proofs` enumerated the file's own 139 constants, by its per-module count over the file whose inventory digest the receipt records as `73316f81`, each closed under the global context and re-checked by rocqchk; its witness line demanded one record's witness because the gate reads only type-ascribed binders, and the FormatBounds and Certificate witnesses are supplied by authoring rather than demanded. No cryptography and no proof checking is implemented: certificate evidence is bytes the file bounds without inspecting, and the kernel receipt stays a host input beside the parsed evidence. The Narcissus derivation and its correspondence to this hand-authored codec stay with U-12's inventory and U-14, so R-05-042, R-05-046 and R-05-051a are not discharged by this file alone; the checked design-admission path, the cryptographic implementations, the session binding and the physical binding stay open, and a format theorem admits no card.
    * **Start:** Q24a's contract, Q24b's closure, the existing proof kernel and canonical parser obligations, and Q22c's session-binding qualification. **Owns:** the bounded read-only manifest and proof-certificate format, checked design-admission path, unit-key challenge-response model, manufacturing endorsement binding, fresh attachment/session epoch, and protocol-binding theorem against the qualified session model. Design admission verifies certificates under the existing kernel and records the accepted assumptions before composition; insertion authenticates an individual unit from the composition's finite admitted set against that cached design decision. A serial string, signature or accepted circuit proof alone grants no authority and supplies no fabrication theorem. **Check:** reject malformed and over-budget evidence, an added axiom, a different model/design, a copied identifier without its key, a foreign unit, replay, cross-session substitution, reset-induced nonce/ephemeral-key reuse and an endorsement for another circuit; extend the session-binding classifier and run its focused command. **Join:** Q24d consumes the admitted identity and epoch; Q24f supplies the physical binding evidence.
    * **Execute:** use the host's verified parsers and proof kernel, with certificates as data and fixed-function module authentication. A new contract, unit outside the admitted set, larger resource budget or different verifier requires ordinary composition. **Done when:** the acceptance predicate distinguishes proof validity, cryptographic identity, physical endorsement and owner authorization, and all rejected neighbors remain rejected through the attachment path.
  * [ ] **Q24d · Realize the host socket and scoped powerbox endpoint** · 32 h, range 20–44 · I · unfunded option
    * **Contract and statement checkpoint:** ModuleAdmission.v supplies the complete seven-state transition/admitting-state tables and the bounded output-path model. Arbitrary modeled frames preserve host memory, capabilities, schedule and composition quota; destination and grant guards refuse cross-client, stale, revoked and replacement traffic. The companion contract retains the full grammar execution, Sail/RTL/mover refinement and electrical envelope; this is not the whole-path production theorem.
    * **Start:** Q24a's landed contract, Q24c's admission result, the powerbox and agent-authority rules, and the existing device-window refinement route. **Owns:** the host-side fixed-function wrapper, Sail-visible operations and broker, plus the containment proof against arbitrary module messages. Authenticated encrypted bounded frames convey only admitted data; the card cannot address host memory, create capabilities, change the schedule or extend its own output quota. A powerbox grant binds the requesting agent endpoint, admitted unit and design/model, allowed input objects, result destination, lifetime and activation epoch; the model holds no grant and its output creates no tool authority. **Check:** generated adversarial frames and a malicious endpoint model exercise all contract transitions; proof and executable comparisons reject stale results, out-of-window traffic, cross-client output, missing consent, revoked consent and grant inheritance after replacement. **Join:** Q24e supplies the cooperating-card security claims and separately scoped pilot arithmetic result, and Q24f supplies socket limits before Q24h can admit the complete candidate.
    * **Execute:** reserve buffers, schedule slots and endpoint objects at composition; idle absence and failure consume only their declared budget. State exactly which electrical fault assumptions bound the arbitrary-card theorem. **Done when:** the host implementation refines its contract, refusal cases reach the public operation, and revocation closes future transfers and invalidates the epoch without claiming to retract prompts already sent.
  * [ ] **Q24e · Prove the pilot circuit arithmetic and private-state lifetime** · 36 h, range 18–54 · X · unfunded option
    * **Start:** Q24a's finite graph and state contracts, Q24b's exact tiny-model closure, the existing Sail/Gallina arithmetic oracles and Q22d's exact-output correspondence findings. **Owns:** reusable operator proofs, their composition over that graph, the pilot fixed-function framing/authentication/sequencing interface against the existing crypto specifications, and a state-lifetime proof covering KV cache, activations, scratch, FIFOs, crypto/session state and reset/abort, including reset-safe DRBG and masking freshness under repeated power cycles and repeated or adversarial handshakes. It relates the specified finite arithmetic through emitted RTL and synthesis to the exact circuit artifact within declared assumptions. **Check:** the prover checks the terms and assumption set; generated differential vectors and seeded quantization, rounding, indexing, reset and stale-state defects distinguish the implementation from rejected neighbors; an explicit cross-session pair demonstrates the isolation statement's scope. **Join:** Q24c admits the resulting certificate and Q24f connects its circuit identity to the supplied physical candidate.
    * **Execute:** prove one small exact graph first and retain composition lemmas. Sail supplies executable interface/arithmetic semantics and the existing proof kernel decides proofs; source-level success does not discharge an unverified emitter or synthesized netlist. **Done when:** the pilot's complete claimed chain and honest-card clearing behavior are checked, with abrupt-power-loss remanence still physical evidence. The complete security contract remains mandatory for every candidate. Extending an arithmetic claim to another graph receives its own estimate before starting and must cover that claimed graph completely; factual accuracy, prompt injection, learned backdoors and output intent are outside the theorem.
  * [ ] **Q24f · Qualify a cold-swappable physical module and socket** · 24 h, range 12–36 · X · unfunded option
    * **Start:** Q24a's electrical and state contracts, Q24e's circuit identity, [the remanence threat methodology](docs/hardware/remanence-threat-decision.md), and a supplied prototype with its complete board, package and fabrication dossier. **Owns:** cold-swap qualification evidence for connector isolation, power and clock domains, debug/manufacturing closure, all auxiliary silicon, unit-key provisioning, design-to-unit binding, and the limits of physical inspection. It records private-state retention after abrupt power loss, extraction and reuse, and the effects of probing, fault injection, temperature and supply disturbances under a stated campaign. **Check:** each claimed board-level absence is traced through every component; a hidden controller, writable execution path, host-memory path or unmatched mask set refuses qualification; measurements name the unit, build, apparatus, conditions and unresolved coverage. **Join:** Q24h consumes this candidate-specific dossier and R-17-058i retains the physical residual; Q24g starts its powered replacement work only after the relevant socket protections qualify.
    * **Execute:** qualify supplied evidence and a bounded prototype campaign; the estimate buys no fabricated part or new laboratory. Missing hardware leaves the item open with an acquisition or campaign owner priced before work begins. **Done when:** powered-down replacement is qualified for one complete candidate under its stated threat model, or the candidate is refused; cryptographic identity never stands for fabrication correspondence or erasure.
  * [ ] **Q24g · Qualify orderly host-live replacement and surprise-removal containment** · 28 h, range 14–42 · X · unfunded option
    * **Start:** Q24a's lifecycle, Q24d's wrapper and epoch, Q24f's qualified socket, and a supplied prototype implementing independent socket isolation and power control. **Owns:** the orderly stop, completion/abort, state-clear, key destruction, endpoint revocation, electrical isolation and socket power-down sequence while the host continues in its composed schedule. Surprise removal receives its own fault transition and physical containment evidence; it never inherits the orderly erasure guarantee. **Check:** removal and insertion at every protocol transition, stuck pins, overcurrent, brownout, partial frames and late authenticated responses leave unrelated host authority and schedule unchanged within declared electrical bounds; a replacement unit receives a fresh session and its own scoped grant. Scrub completion precedes management-key destruction; timeout allows isolation but earns no erasure claim. **Join:** Q24h may claim host-live replacement only for the qualified mode and candidate.
    * **Execute:** keep absent slots idle, reject designs or units outside the preadmitted finite set, and load no driver or proof plugin at insertion. Conversation migration requires separately admitted bounded state transfer and earns no continuity claim here. **Done when:** the complete sequence and fault cases meet both protocol and electrical predicates, or the module stays cold-swap-only; unsafe removal cannot be described as successful erasure.
  * [ ] **Q24h · Admit a complete candidate and compare the inference architectures** · 18 h, range 12–24 · I · unfunded option
    * **Start:** the candidate's applicable Q24a through Q24g outputs; a cold-swap-only comparison consumes Q24a through Q24f and does not wait for Q24g. Also consume the existing on-die and remote inference contracts, Q4's demand record and the product demonstration set. **Owns:** the integration verdict for the exact model, circuit, physical unit set, socket, host generation and replacement mode, together with a whole-workload comparison of throughput, prompt latency, energy, footprint, total trusted and proved surface, model flexibility, replacement lifecycle, manufacturing/ownership cost and lost functionality. **Check:** every mandatory security theorem, implementation connection, resource bound, physical qualification and grant/lifecycle clause has candidate-specific evidence, and each additional arithmetic claim has exactly its stated proof scope; any missing member refuses admission. Performance figures are measurements of the composed candidate, including encryption, transport, state clearing and idle reservation, never a vendor token rate transferred to the host. **Join:** the optional instantiation may be credited only at this gate; any later mobile candidate must carry the full mobile workload and its own power, thermal, size and removal evidence.
    * **Execute:** compare equivalent functions and assurance endpoints, keeping honest-card correctness distinct from arbitrary-card containment. Removing ordinary on-die or remote inference requires a separate evidence-supported scope amendment showing the complete product, assurance and lifecycle comparison warrants it; immutability alone supplies no pure-win conclusion. **Done when:** the candidate is admitted for its measured scope or refused by a named failed predicate, the retained alternatives and residuals are explicit, and R-18-004a's floor has gained no dependency on this optional path.

The standalone [Q25 series](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#checklist-items-q25-series) owns HoldFast development and its estimates. FreeHold owns the [adoption decision](#holdfast-adoption-decision) and the evidence for its installed components.

* [ ] **Q28 · Qualify the research premises against concrete consumers**
  * The [proof-research critique](docs/background/critique.md#proof-research-and-the-premises-it-can-remove) maps the remaining work. Q5b owns the actual-workload placement comparison, M6.2b-0 the corpus-fitting metatheory and checker profile, and [U-25](docs/assurance/unassigned-proof-map.md) the compiler seam statement, fed by U-01's policy and U-08's observations. The whole-tower linking proof remains outside that slice. Their existing estimates remain with those owners. The children below price distinct qualification pilots, not the full cryptographic proof program, supplier characterization, or production implementations.
  * [ ] **Q28b · Qualify a finite two-source extraction route**
    * `Q28b-i` completes the unconditioned-joint derivation, adaptive prior-history multi-block seed accumulation bound, and 256-bit TM-8 conditioner composition interface in Gallina; `Q28b-ii` retains S5's characterized physical source model, concrete TM-8 distance instantiation, and boot resource/implementation fit.
    * [ ] **Q28b-ii · Instantiate Q28b against S5's characterized sources and concrete TM-8 conditioner** · 14 h, range 8–20 · X · after the M8a gate
      * **Remaining estimate basis:** S5's physical source model and independently reviewed premises (4–10 h), the concrete TM-8 conditioner map and image distance (4–10 h), and finite source/boot resource fit, refusal cases and hosted review (range 8–20 h across remaining instantiation, fit and review). Missing S5 inputs keep qualification open, and a failed fit requires a replan.
      * **Owed before the candidate is qualified:** S5's source model and independently reviewed physical premises, concrete TM-8 conditioner map and distance bound, finite source and boot resource fit, implementation refinement, and every physical claim.
  * [ ] **Q28c · Check agreement with one bounded cooperating peer** · 36 h, range 12–60 · X · after the M8a gate
    * **Start:** R-17-016b, this platform's canonical descriptor, and a cooperating peer's versioned grammar and decoding semantics. **Owns:** the finite comparison domain, representation correspondence and an equivalence proof or a concrete disagreement. **Join:** evidence that each grammar describes the exact implementation being compared; unavailable peer artifacts leave the agreement claim open.
    * **Check:** compare acceptance and decoded meaning, including invalid encodings and bounds, under an explicit maximum input size and configuration. A proof uses the existing proof kernel and audited assumptions; testing alone earns only differential evidence. Report a counterexample, a proved bounded agreement, or a resource/input refusal with no universal interoperability claim.
    * **Execute:** select one small identity-bearing format before attempting a protocol family. Reuse existing parser and canonicity work, and leave their full implementation and lowering obligations with their current owners.

<a id="web-application-qualification"></a>

* [ ] **Q29 · Qualify the shared browser engine as a web application host**
  * **Commissioning:** the remaining implementation is an unfunded product option. A named product need, complete prerequisite and acquisition costs, an independently reviewed acceptance predicate and a budget decision are required before dispatch. Its retained estimate remains in the option portfolio; deferral supplies no labor saving and no first-release dependency.
  * The [web application strategy](docs/implementation/userspace-porting.md#web-applications-one-engine-and-a-capability-scoped-host) selects hosted and packaged frontends over the browser's engine, with a typed native bridge under R-14-008g through R-14-008j. This is part of the [§18](docs/spec.md#18-realization)-deferred browser program. The estimates buy the bounded outputs below, not Servo bring-up, a complete JS engine, the platform Wasm proofs, or production implementation of every web API. Those missing prerequisites receive implementation owners and estimates before their consumers open; a source survey supplies no admission evidence.
  * [ ] **Q29b · Exercise one shared-engine source-port pilot** · 32 h, range 16–48 · X · unfunded option
    * **Start:** landed Q29a, a usable source-retargeted engine with the declared interpreter subset, and the concrete IDL/display/store client interfaces. **Owns:** one pilot frontend shown as a tab, standalone app and embedded view, its packaged asset form and a narrow Rust native backend through the generated bridge, including a one-operation binding emitter from the existing profile declaration. This is not a general upstream WIT compiler or full WASI implementation. **Join:** admitted engine/interpreter artifacts, powerbox and native service implementations, and the composition's origin and scheduling budgets; a host-only mock is not target integration.
    * **Check:** the three surfaces identify the same engine closure, separate app profiles retain no shared mutable state or grants, packaged scripts remain interpreted, and the backend admits no ambient path or Node API. Test the contract's navigation/revocation and offline cases. Audit selected source licences and the complete dependency closure before incorporation. A missing upstream API or incompatible dependency yields a priced gap rather than an unbounded framework port.
    * **Execute:** prefer a separable PWA/Tauri-shaped frontend and one bounded native operation. Use [Servo's embedding seam and the typed-boundary comparison](docs/implementation/userspace-porting.md#servo-the-contained-browser-engine) to account for values, copies and callbacks in the one-operation bridge. Replace host-specific APIs. This cell prices pilot glue. The engine, certifier and service proofs retain their own owners.
  * [ ] **Q29c · Qualify isolation, compatibility and resource cost of the pilot** · 24 h, range 12–36 · X · unfunded option
    * **Start:** landed Q29a thresholds and Q29b's pilot. **Owns:** versioned WPT/test262/Wasm and workflow results for the declared subset, adversarial bridge/lifecycle results, a reproducible resource comparison and an engine-update regression/reboot exercise. **Join:** the target's timing model or qualified hardware, exact admitted closure and fixed composition; absent target evidence leaves the target performance verdict open.
    * **Check:** report cold launch, input-to-paint, frame and bridge latency, foreground/background progress, resident memory by class, executable/store footprint and update recovery against the frozen thresholds. Compare the same frontend in all three surfaces and with/without its native operation. Include worker/cache exhaustion, late replies, revoked handles and signed-asset substitution. Record passes, failures and unsupported cases; test evidence cannot replace admission or confinement proofs. No JIT-parity claim follows from packaging or host timings.
    * **Execute:** use existing test generators and upstream conformance corpora where an oracle exists. A failed threshold narrows the supported profile or returns a named implementation gap for pricing; it never enables JIT, a second engine, extra background slots or weaker isolation. Record the remaining production browser/API program separately from pilot completion.

<a id="open-compute-qualification"></a>

* [ ] **Q30 · Qualify open compute interfaces without weakening platform guarantees**
  * The [compute compatibility contract](docs/implementation/compute-compatibility.md) applies R-04-001a and R-13-018a through R-13-018c. These cells price a feature/semantic contract and bounded pilots, not full OpenCL conformance, the ROCm ecosystem or a production compiler. No compute API is added to the first-release floor. Each unmet prerequisite gets its own implementation owner and estimate before dependent implementation starts; existing compiler, admission, V/M and service work keeps its own cost.
  * [ ] **Q30b · Qualify an admitted OpenCL source and SPIR-V pilot** · 40 h, range 24–56 · X
    * **Start:** landed Q30a and reviewed frontend/IR, backend and native dispatch/pool interfaces for adapter and corpus preparation. Target implementation consumes accepted foundations at Join. **Owns:** bounded adapter glue and the reduction, work-group-barrier stencil and GEMM pilots, with source and SPIR-V inputs feeding one execution path. **Check:** the linked contract's positive, negative, numerical, admission and resource cases on the actual admitted target; compare the same work with direct V/M code and identify original source through final bytes. **Join:** the accepted frontend/IR correspondence, certifying backend and native dispatch/pool implementation, ordinary generation admission/boot and the applicable V/M execution and timing evidence. Host execution alone does not close this item.
    * **Reuse and estimate basis:** [Oclgrind and the shared pilot corpus](docs/implementation/compute-upstream-review.md#supplementary-pilot-instruments) replace bespoke diagnostic and duplicate case authoring. Qualify one positive kernel and seeded access, race and barrier defects, then extend the frozen cases. Q30b owns the runner and result schema consumed by Q30c/Q30e. The range includes acquisition, instrument/IR qualification, adapter work and target integration; it discounts no frontend or lowering theorem. An unsupported diagnostic route returns a priced gap before replacement tooling is built.
    * **Execute:** establish one complete proof/admission path before extending features. The cell buys pilot integration and qualification after its foundations exist, not missing general frontend proofs, target hardware or certifier implementation. Use a finite generated input domain and upstream tests; report exclusions separately from passes. A failed route returns an owned gap, not relaxed admission.
  * [ ] **Q30c · Qualify HIP source adaptation and one library operation** · 30 h, range 18–42 · X
    * **Start:** landed Q30a, Q30d's reviewed translation-relation signatures and Q30f's native-dispatch interface. Author the HIP/API contract, fixtures and library mapping beside Q30b; implementation-dependent work consumes accepted foundations at Join. **Owns:** the same kernels through the selected HIP source/API adapter and one named, versioned BLAS GEMM interface with its numerical/resource contract. **Check:** preserve launch, synchronization, error and numeric semantics; apply the linked adversarial corpus and compare source/IR/native results and V/M costs. State the exact library operation and unsupported features; neither a working HIP kernel nor GEMM establishes rocBLAS/MIOpen or full ROCm compatibility. **Join:** Q30b's admitted execution path, accepted HIP translation correspondence, certified library/adapter closure and the existing matrix-backend qualification.
    * **Reuse and estimate basis:** consume Q30b's corpus and runner, then qualify [CLBlast's direct GEMM](docs/implementation/compute-upstream-review.md#supplementary-pilot-instruments) against the frozen hipblasSgemm semantics. Freeze one configuration offline; implement no runtime tuner, indirect-GEMM pre/postprocessing pipeline or whole BLAS runtime for this bounded operation. A mismatch rejects the kernel or keeps it only as a test reference. The range retains source/notice qualification, adapter work and distinct target cases, with shared harness work charged only to Q30b and proofs still owned by Q30d/Q30e.
    * **Execute:** assess chipStar-style reuse before a new translation stack. Keep HIP's vendor API status distinct from OpenCL/SPIR-V standardization. No GPU driver, opaque firmware, runtime compiler, memory overcommit or extra scheduling authority is introduced. Missing library/translation proofs receive priced owners before that branch opens.

  * [ ] **Q30d · Establish pilot source-to-IR correspondence** · 80 h, range 40–120 · X · after the M8a gate
    * **Research handoff:** The [arithmetic handoff](docs/implementation/contracts/compute-semantic.md#arithmetic-research-handoff) identifies restricted PIT and finite circuit/transform candidates while preserving the exact source, effects and numerical correspondence owed here.
    * **Start:** Q30a's frozen pilot subset and semantic interfaces, plus the accepted compiler and proof foundations assigned by M1 and the unassigned proof map. **Owns:** correspondence from the original OpenCL C, selected SPIR-V and HIP pilot inputs through the selected frontend transforms, including options and library identities, and their evidence-checking connection. **Check:** source, option, transform and library substitutions invalidate the relevant evidence; all three pilot routes connect to the existing final-image proof chain. **Join:** Q30e and the existing certifier; a relation starting at translated IR alone does not satisfy this item.
    * **Execute:** qualify one complete pilot route before expanding across the frozen reduction, stencil and GEMM domain. This conditional range buys bounded pilot integration and proofs, not complete OpenCL/HIP metatheory, a general verified frontend or the backend's existing obligations. An unavailable semantic or checker foundation requires an explicit priced replan before dependent implementation.
  * [ ] **Q30e · Prove pilot V/M arithmetic and synchronization lowering** · 64 h, range 32–96 · X · after the M8a gate
    * **Research handoff:** The [arithmetic handoff](docs/implementation/contracts/compute-semantic.md#arithmetic-research-handoff) separates algebraic certificates from executable lowering, rounding, overflow, scratch and WCET; no asymptotic result closes this pilot theorem.
    * **Start:** Q30a's numerical, work-group and resource contract, Q30d's relation signatures and the applicable frozen target semantics. **Owns:** the pilot lane/work-group simulation, arithmetic helpers, barrier and atomic-operation lowering, and their resource witnesses. **Check:** preserve atomicity and progress across every permitted conflicting actor; reject divergent barriers; compare numerical edge cases with the selected oracle and prove the admitted operation relation. A claimed matrix path needs evidence from its actual emitted operations. **Join:** M1's backend, Q30f and the independently qualified V/M implementation from M0.8c/M10.
    * **Execute:** begin with one complete bounded kernel and extend its checked relation to the other pilot shapes. This conditional range covers those kernels and their helpers; hardware qualification, general vectorizing compiler correctness and arbitrary library functions retain separate owners. Missing target instructions or proof foundations block their consumer rather than relax its numeric or admission contract.
  * [ ] **Q30f · Realize shared native compute dispatch and pools** · 48 h, range 24–72 · X · after the M8a gate
    * **Start:** Q30a's fixed handle, queue, event and error interfaces, with the native pool and admission contracts. **Owns:** one bounded native dispatch path shared by OpenCL/SPIR-V and HIP, its object lifetimes, worker bindings and restart behavior. **Check:** exhaustion, stale handles, forbidden aliases, cyclic waits and restart with in-flight work have the specified outcomes; submission cannot name foreign workers or import runtime executable authority. **Join:** ordinary generation admission and boot, accepted memory/schedule proofs and Q30e's executable kernels.
    * **Execute:** bind existing native workers and fixed backing before extending source adapters. The range is conditional on those primitives and buys adapter integration with their proofs; it does not implement another scheduler, allocator, kernel or admission checker.
  * [ ] **Q30g · Qualify the next standards and library slice** · 80 h, range 40–120 · X · unfunded option
    * **Commissioning:** retain this next-slice expansion as an unfunded option. Entry requires a named workload whose required API or library coverage is absent from Q30b–Q30f, measured value, separately priced gaps and a finite acceptance budget. Existing pilot obligations remain with their current owners; no wider standards surface is implied by completing them.
    * **Research handoff:** Consult the [mathematical candidates](docs/implementation/compute-compatibility.md#mathematical-candidates-for-later-proof-work) when selecting a later slice. Their unselected workloads and missing bridges do not enlarge the frozen pilots.
    * **Clustering candidate:** the [e-means and SuperEMeans consumer-selection gate](docs/performance/e-means-assessment.md#consumer-selection-and-acceptance) retains search-index and quantization-codebook training, including SuperEMeans' dimension-pruned e-means variant, as possible later numerical workloads. First name an actual consumer and retained baseline, then price the finite numerical, rotation/memory, cluster-balance, constant-time/WCET, proof and target-comparison gaps under this cell's commissioning rule before implementation. Q30b/Q30c's frozen pilots and the first-release scope retain their existing boundaries.
    * **Start:** Q30a's feature map and a reviewed next-slice selection, including the frozen-to-current standard delta and exact conformance-corpus provenance. **Owns:** the complete semantic, implementation and qualification obligations of that bounded selection, or its explicit rejection and priced prerequisite plan. **Check:** every newly advertised feature has its applicable correspondence, resource, numerical and conformance evidence; unsupported and unimplemented cases remain separate, and the full-profile online-compiler conflict remains visible. **Join:** Q30b/Q30c and the foundations needed by the selected feature or library operation.
    * **Execute:** select and freeze one next slice before implementation, prioritizing the largest applicable standard surface. This is a conditional allowance for that slice, not a finite estimate for full standards conformance or whole HIP/ROCm libraries. A broader slice or new foundational theorem requires repricing at entry; no unselected feature receives implementation credit from this cell.
    * **Candidate slices recorded for selection:** the [graphics API surface](docs/implementation/compute-compatibility.md#graphics-api-surface) assesses `Shader`-model compute pipelines, ordinary Vulkan and Vulkan SC frontends over Q30f's internal native dispatch, and graphics pipelines, which wait on the R-12-083 renderer and the image/sampler audit. Standard-facing interfaces are preferred for application ports; Vulkan SC is a separate API variant, not ordinary Vulkan compatibility. OpenGL enters only as producer-side GLSL source for named applications. Selection, pricing, exact-revision and licence readings remain this cell's entry work; no candidate is credited, pinned or implemented by being listed.
    * **Graphics selection record:** follow the [frontend and porting acceptance](docs/implementation/compute-compatibility.md#frontend-selection-and-porting-acceptance) on one named workload: compare ordinary Vulkan call preservation, SC adaptation and direct native execution; freeze the complete shader/pipeline closure and supported feature set; separate shared frontend/renderer/proof cost from application edits and build integration. Record admission-only divergences, resource/lifecycle cases and measured adapter cost. The smaller native interface stays internal, all missing foundations are priced before implementation, and this conditional allowance supplies no full Vulkan or stock-binary claim.

* [ ] **Q31 · Compare a fixed package layer against roster-wide re-lowering** · 12 h, range 8–16 · I · after the M8a gate
  * **Default and contract:** R-13-028 selects the [fixed-package contract](docs/implementation/contracts/fixed-packages.md). Unchanged package objects and authenticated package-local proof verdicts are reused; concrete-layout TAL and generation-wide checks remain fresh. The [comparison](docs/implementation/comparisons/package-layer.md) qualifies its costs against explicitly constructed roster-wide optimization, rather than withholding ordinary incremental installation until an optimization wins.
  * **Host entry binding:** [The fixed-package composer](tools/composer/README.md#fixed-native-packages) checks the image entry against the recipe's selected artifact. Focused two-package controls accept either declared selection and refuse substitution of the peer's valid entry while preserving the prior image. These controls supply no real-roster, native producer, proof or cost-comparison acceptance.
  * **Reuse the [compiled-caller trial](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/workflow-contract.md#reusing-a-compiled-caller)** for the private-layout change. Keep the caller object, proof and public ABI fixed. Check both provider locks and resolved call destinations. Reject a stale lock, incompatible ABI, redirected call or swapped receipt. The [protected packet fixture](docs/implementation/contracts/fixed-packages.md#protected-holdfast-packet-call-layout) also tests a raw-entry alias with unchanged loaded bytes. The AArch64 trial supplies host controls. Each purecap link needs its own admission.
  * **Execute** the fixed and roster-wide builds with the same roster, backend and profile. Report cross-package merge and retained-export bytes, package-relative geometry and escape costs, schedule slack, reserved span and padding per island, and turnaround with one package changed. Keep this comparison separate from moving one unchanged package to two layouts. An unknown coefficient leaves the performance claim open and authorizes no rewrite.
  * **Dispatch. Start:** the accepted backend, M7.1 roster and M6.10 composer for the measured comparison. **Owns:** the bounded cost and modular-proof qualification; existing compiler, TAL/CIC and native joins retain their owners and estimates. **Check:** the contract's two-layout and authenticated-state controls plus the comparison's measured clauses. **Join:** an optional optimization is a named replacement artifact with fresh evidence, never an implicit install pass.
  * **Done when:** the declared roster has revision-bound capacity, timing, proof and turnaround evidence and a disposition for the optional optimization. Selecting the fixed-package policy or passing host fixtures alone does not close this item.

* [ ] **Q32 · Qualify workflow profiles and app hibernation**
  * The [workflow contract](docs/implementation/workflow-profiles.md) owns the literature disposition, preset recipes and qualification cases. These cells price a finite model and bounded pilots, not full application ports, a general heap allocator or the production proof tower. Q22a's interface, M4.4/R2's runtime barrier, the storage path and existing schedule/placement proofs keep their own implementation costs. Missing prerequisites receive priced owners before dependent work starts.
  * [ ] **Q32b · Qualify semantic checkpoint and slate reuse on an admitted pilot**
    * `Q32b-i` proves semantic-only checkpoint formats, transactional crash-cut preservation, lock/unlock current-grant recovery, and full `Roots` reuse-barrier enforcement in [SemanticCheckpoint.v](proofs/SemanticCheckpoint.v) and delivers the bounded GC-free C17 pilot engine (`components/checkpoint/`) under ASan/UBSan and compiled mutation controls; `Q32b-ii` retains live M4.4/R2 target barrier joins, executable storage/boot target traces, and competing app port integration.
    * [ ] **Q32b-ii · Join semantic checkpoint pilot to M4.4/R2 barrier and executable target traces** · 26 h, range 12–40 · X · after the M8a gate
      * **Start:** landed `Q32b-i` (`SemanticCheckpoint.v`, `components/checkpoint/`), Q32a, plus executable storage, kernel barrier, admitted scheduling and two available bounded app workloads. **Owns:** one editor-like document workload and one competing image workspace exchanging preassigned backing on target, with transactional semantic state, authority reconstruction and explicit recovery. **Check:** generated crash points and stale-register, saved-context, loan, DMA, checkpoint-space and late-reply cases through the actual public path; target traces bind released bytes and completion time to Reusable and the declared deadline. **Join:** M4.4/R2 machine evidence and the storage/boot refinement. Host-model success alone cannot close this item.
      * **Execute:** reserve the full transition workspace and failure destination; compare frozen residency against hibernation on identical useful state. Missing app or runtime foundations remain separate prerequisites, not unpriced additions to this pilot.
      * **Reuse the editor pilot for lock/unlock recovery:** carry its successfully committed, declared document edits, cursor and bounded undo through an authenticated semantic checkpoint and Q33's measured-chain path. Check restoration of acknowledged durable state, refusal of revoked or expired grants and absence of restored tagged state or session authority; an incomplete checkpoint retains the declared recovery outcome. Charge checkpoint I/O, workspace and endurance, and measure first useful response while preserving the required lockout deadline and session-state clearing. Reuse the existing lifecycle and crash-cut campaign; Q33 retains boot-path ownership and Q10 consumes this case in its full product workload.
  * [ ] **Q32c · Instantiate workflow presets and measure reclamation economics**
    * `Q32c-i` formalizes the six workflow preset recipes, explicit reachable mode/profile/focus graphs, standing-service preservation, peak steady/transition byte ledgers, `Reusable`-gated overlap accounting, strategy comparisons, and toggle-burst endurance/quarantine bounds in [WorkflowPresets.v](proofs/WorkflowPresets.v) alongside [workflow_presets.py](tools/vos/workflow_presets.py); `Q32c-ii` retains live composed-roster preset instantiation, target hibernation/resume measurements, and R-18-004 product-floor checks.
    * [ ] **Q32c-ii · Instantiate live workflow presets and measure composed reclamation economics** · 15 h, range 7–23 · X · after the M8a gate
      * **Start:** landed `Q32c-i` (`WorkflowPresets.v`, `workflow_presets.py`), Q32a's admitted catalog schema, Q32b's integrated path, available qualified ports and the composed-roster measurement instruments. **Owns:** concrete preset instances or explicit unavailable reasons for every recipe; reachable power/profile/rung combinations; companion apps, continuing services and recovery policies. **Check:** each enabled preset meets its applicable product floor and bounds; record steady and transition memory, checkpoint storage/endurance, focus/resume latency, retirement bursts, swept bytes, quarantine high water and foreground service under repeated toggling. Browser recipes retain Q29's deferred port gate; development retains its separate build mode and boot-only execution.
      * **Execute:** compare fixed pools, regions and semantic hibernation before reopening a general heap allocator. Use the [reclamation comparison](docs/background/architectural-alternatives.md#app-hibernation-and-multi-mode-scheduling-adopt-bounded-lifecycle-reuse-retain-revocation) to distinguish the time to invalidate authority from the time to finish reuse. Charge outstanding holders, swept work and finite namespace or quarantine pressure to the measured composition. Removing scans requires a separate reviewed equivalence and architecture amendment.

* [ ] **Q33 · Bound and shorten every re-execution of the measured chain**
  * `Q33-i` supplies the Crown-Jewel Rows 12 and 26 specification, JSON schema, semantic validator, R-15-190b OFF-image loader-fill proofs, R-15-247d suffix rider proofs and R-09-006b symbolic chain-latency proofs. R-15-198 now fixes the ordered walk and its suffix entry points (F-447). [Reset table](docs/hardware/reset-power-sequence-table.md#2-composition-structure-row-12)
  * [ ] **Q33-ii · Emit devicetree sequence table and measure staged boot in emulator cycles** · 7 h, range 4–10 · I · after the M8a gate
    * The [host validator](docs/hardware/reset-power-sequence-table.md#3-the-r-15-247d-discharge-and-admission-rider-row-26) checks rider targets against their suffix inventories and checks release order at every concrete entry index. Focused controls cover both checks.
    * **Owed:** register acts `F-444`–`F-446` and `F-448`, devicetree emission for Crown-Jewel Rows 12 and 26, in-place re-verification and loader-filled OFF-image extents in M3.5, staged release in M7.1's table, and R-09-006b per-domain/per-release-point constants in `target_model_cycles` (`DP-6`/`DP-7` remain `proposed`).
    * **Dispatch. Start:** landed `Q33-i` (`DischargeSequence.v`, `ResetTable.v`, `reset-table.schema.json`, `reset_table.py`), `M3.5`/`M7.1` boot harness, and the resolved register acts named above. **Join:** M3.5 firmware and M7.1 image. Q1 reads constants against DP-6/DP-7 and Q9 consumes their restart component.

* [ ] **Q34 · Specify, prove and qualify the laptop's elastic desktop domain**
  * The general-purpose laptop's elastic domain (R-07-037e through R-07-037i, R-08-047a through R-08-047e, R-11-006c) and same-session interpreted app path (R-14-013e) need the kernel and pool proofs, yield-point pass, precomposed host, isolated-domain composition (R-14-011c) and desktop qualification priced below. The elastic-domain contract is `CJ-ELASTIC`. Application ports, the deferred browser, and the existing kernel, revocation and compiler obligations keep their owners (M4.4, R2, M1). The handset's cellular, eUICC and emergency program remains outside the first release under R-02-003b.
  * [ ] **Q34c · Verify the pool service and the heap library**
    * [Q34c-i](docs/implementation/completion-log.md#q34c-i-prove-pool-size-class-island-barrier-and-descendant-lifetime-refinements-in-gallina) proves the [pool and heap contract](docs/implementation/elastic-pool-reference.md) in Gallina.
    * The [movable-storage handoff](docs/implementation/contracts/elastic-domain.md#research-handoff-for-movable-storage) remains optional. It requires separate relocation, alias, revocation and bounded-yield proofs.
    * Two findings.
      * **`F-782` (closed).** [Exact heap bounds](docs/spec.md#r-08-047b) cover the selected size class or the requested length rounded up to its representable granule.
      * **`F-783` (closed).** `HeapGuarantees` requires both `HeapNarrows` and eager zeroing at every handoff, including reuse.
    * [ ] **Q34c-ii · Realize native pool service, heap library and M4.4/R2 barrier integration**
      * [Q34c-ii-a](docs/implementation/completion-log.md#q34c-ii-a-author-gc-free-c17-pool-service-heap-library-and-m44-holder-barrier) covers the GC-free C17 service, default heap library and M4.4 holder barrier on the host.
      * [Q34c-ii-c](docs/implementation/completion-log.md#q34c-ii-c-bind-reader-receipts-to-the-native-pool-barrier) checks delayed readers, close authority and stale grants through quarantine and reuse.
      * [Q34c-ii-d](docs/implementation/completion-log.md#q34c-ii-d-lower-the-pool-service-and-replay-a-purecap-grant-history) checks delayed holders, zeroing, reuse and stale grants on a compiled purecap pool.
      * [ ] **Q34c-ii-b · Lower pool service to purecap target and join M4.4/R2 sweep** · 4.5 h, range 2.7–6.3 · I
        * **Start:** landed `Q34c-ii-a` C17 pool service and M4.4 holder-map barrier, `Q34c-i` Gallina specifications, and M4.4/R2 runtime revocation sweep interfaces. **Owns:** the installed capability and compiler binding, the live M4.4/R2 sweep and bitmap join, and cold Guest CI proof and target acceptance. **Join:** M4.4/R2 for executable barrier and sweep, Q34f for host consumption, and Q34e for desktop qualification.
        * **Check** the [pool histories](#pool-accounting-across-clients) against the installed service and Gallina state. A delayed holder must prevent reuse even after the payload charge falls. After sweep, zeroing and reuse, release with the old grant must fail and leave the new allocation intact.
  * [ ] **Q34d · Place yield points and check the yield bound in the certifying toolchain**
    * `Q34d-i` formalizes CFG poll-site placement, strip-mining, sink-before-yield lowering, compositional `FnCostTriple` cross-call soundness, static cost-counter gaps, and `TAL-014` expressiveness in [YieldBound.v](proofs/YieldBound.v) alongside the executable host verifier [yield_bound.py](tools/vos/yield_bound.py); `Q34d-ii` retains certifying-toolchain pass integration, native purecap lowering, and measured overhead on the demonstration set.
    * [ ] **Q34d-ii · Integrate yield-point pass in certifying toolchain and measure demonstration overhead** · 14 h, range 8–20 · I · after the M8a gate
      * **Start:** landed `Q34d-i` (`YieldBound.v`, `yield_bound.py`), the M1 backend and its WCET cost annotation (R-11-015). **Owns:** the toolchain pass placing a poll site on every loop back-edge and recursive-call entry with strip-mining, the static cost counter that calls invocation (iii) at the declared call interval, the check that every path from *switch-requested* yields within one reaction, the sink-before-yield lowering on *switch-requested*, and the per-reaction cost check against the yield bound (R-07-037h), including the per-function entry-to-first-poll, poll-to-poll and last-poll-to-exit triple a reaction crossing a call needs. If the pinned TAL's cost facet cannot express that triple, the facet change is a version bump under that language's TAL-014 and is re-priced here before implementation rather than absorbed. **Check:** a back-edge without a poll site and a reaction above the declared bound are both refused; measured yield overhead on the demonstration set's members is reported against their unmodified builds. **Join:** Q34e, which admits the demonstration set's members under the bound.
  * [ ] **Q34e · Qualify the desktop member on the demonstration set**
    * `Q34e-i` formalizes the `R-08-047d` pool exhaustion ladder, `R-11-006c` focus dispatch bound, `R-07-037g` minimum-share admission over an eight-member desktop roster with a build member, and `R-11-022a` offline slot-geometry comparison in [DesktopAdmission.v](proofs/DesktopAdmission.v) alongside [desktop_admission.py](tools/vos/desktop_admission.py); `Q34e-ii` retains live M7.1 composed-image target measurements, actual input-to-response timing, and the live exhaustion campaign.
    * [ ] **Q34e-ii · Measure live desktop demonstration set and exhaustion campaign on target** · 24 h, range 12–36 · X · after the M8a gate
      * **Start:** landed `Q34e-i` (`DesktopAdmission.v`, `desktop_admission.py`), Q34b through Q34d, M7.1's composed image and R-18-004d's demonstration set with the domains, principals, member weights and reference interactive app named. **Owns:** execution of at least eight mutually distrusting live app principals in separate reserved domains, including a concurrent toolchain build, measured input-to-response time, and the target exhaustion campaign. **Check:** R-18-004a(vi)'s two bounds at their gates (R-18-004c), plus full pool, floor reservation at launch, hibernation of the least-recently-focused permitted member, protection of the focused member, and repeated launch at the ceiling, each with its declared outcome. **Join:** Q10's product judgment and R-18-036's exhaustion campaign.
      * **Execute:** use this campaign for one bounded comparison of the standing envelope-slot layout with a candidate permitted by the [focus-visit contract](docs/spec.md#r-11-022a). Hold the roster, operating point, total domain share, reserved band, peer grants and EEVDF weights and requests fixed. Vary the domain's offline slot geometry, keeping member dispatch inside the domain unchanged; charge every switch, poll, clear and unusable slot tail, and re-derive the [focus dispatch bound](docs/spec.md#r-11-006c) over the required loads, rungs and permutations. Retain a candidate only when the derived bound and measured input-to-response improve with no weaker member or peer service bound, no larger admitted memory peak and every existing timing, resource and product limit met. A shorter visit period alone earns no response-time claim; a rejected or inconclusive comparison keeps the standing layout and completes no other acceptance clause.
  * [ ] **Q34f · Build and qualify the same-session Wasm application host**
    * `Q34f-i` formalizes canonical bundle validation, clear-group isolation, binding-scoped import dispatch, transactional `Replace`, sweep-before-reuse `Cancel`/`Close`, authenticated semantic `Restore`, and epoch non-wrap in [WasmAppHost.v](proofs/WasmAppHost.v) and delivers the bounded GC-free C17 host lifecycle engine (`components/wasm-host/`) under ASan/UBSan and compiled mutation controls; `Q34f-ii` retains Q34g proved Core 3.0 engine integration, Q34h resident producer wiring, Q34d native yield joins, and composed target measurements.
    * [ ] **Q34f-ii · Integrate proved Core 3.0 engine, resident producer and target measurements** · 89.5 h, range 55–124 · I · after the M8a gate
      * Exercise [Try this edit](docs/implementation/contracts/application-host.md#try-this-edit) on the real host under the concurrent load. Compare both access displays with independent host and powerbox records. Extend the [bounded lifecycle controls](components/wasm-host/README.md#lifecycle-operations) to check actual dispatches. A preview cannot use live imports. Discard leaves the original responsive. Keep requires the exact reviewed bundle and scope, complete preview retirement and ordinary replacement. Charge both activations and the transition.
      * **Research handoff:** The [Wasm workload handoff](docs/implementation/contracts/wasm-execution.md#mathematical-research-handoff) identifies algorithms worth comparing only after a matching workload is selected. The integer 3SUM/APSP results update research status; their formal word-RAM programs still need a constructive finite-size and resource comparison before selection. They supply no interpreter throughput, new engine feature or estimate reduction.
      * **Start:** landed `Q34f-i` (`WasmAppHost.v`, `components/wasm-host/`), the landed [application-host contract](docs/implementation/contracts/application-host.md), Q34b/Q34c's reviewed domain and pool interfaces, and the pinned Core 3.0/import interface; broad implementation additionally consumes a credible supply verdict from Q10-i. Descriptor, lifecycle and adapter authoring proceeds beside Q34g/Q34h; a mock engine supplies development feedback only. **Owns:** live integration with Q34g's proved Core 3.0 interpreter, Q34h's resident producer, Q34d's native yields, bounded resource profiles and target launch/edit-to-response measurements under R-14-013e through R-14-013h. **Check:** the contract's offline local/fetched and concurrent-guest workflows; reject forged identities, stale handles/replies, malformed closure or metadata, incompatible ABI, full pools and incomplete retirement; exercise growth, bulk operations, guest recursion and nonterminating start/cancellation; crash on each side of commit and preserve acknowledged durable work. Prove adapter confinement and lifecycle refinement rather than relying on tests alone. Measure cold/repeated launch and edit-to-response, shared/private/transition memory and required first-class placement under the declared desktop load with fixed-tier deadlines intact. Optional caches/reuse, service batching and locality tuning join only through Q34j. **Join:** Q34d's checked native yields, Q34g's proved engine, Q34h's admitted resident producer and M7.1's composed image before Q34e and Q10's PL-11 qualification; M6.10 retains native successor builds.
      * **Estimate basis.** Consume Q34g's core fixtures. Reuse the [slot-reuse regression](components/wasm-host/README.md#lifecycle-operations) in the live adapter campaign. The C harness and independent oracle now isolate a previous valid reply, an old activation and an old handle epoch under the same grant. The lower endpoint drops their setup. The upper endpoint allows rebuilding the sequence for live queues. Prove the lifecycle, join actual cancellation and delayed delivery, and retain full-language failures, native comparisons and the end-to-end campaign. Reuse a versioned target capture only with identical inputs. Q34j owns optional comparisons.
      * The [Wasm execution contract](docs/implementation/contracts/wasm-execution.md#qualification-and-refutations) fixes the baseline campaign: unchanged independently produced modules exercise every Core 3.0 feature's positive and bounded failure cases, relevant feature interactions, host roots during GC and retired references. Record native instruction/dispatch counts, traffic, complete frontend/service costs, first-response tails and maximum poll intervals at the target evidence tier. Q34f/g/h's minimal workflow checkpoint establishes functional, language, confinement and resource/yield acceptance and records performance pass/fail/undecided; Q34e/Q10 still require all declared final limits. Optional representation, register-state, fusion, caches/reuse, batching/locality, whole-loop and specialization comparisons belong to Q34j after that checkpoint. Its [selection gate](docs/implementation/contracts/wasm-execution.md#selection-gate-for-optional-acceleration) identifies a versioned workload, measured need, finite investigation/stop condition, priced scope/owner and proof predicates before commissioning; an unselected option creates no comparison build. The [performance ranges](docs/performance/performance-estimates.md#wasm-recovery-evidence-and-estimates) remain conditional estimates and close no gate.
  * [ ] **Q34g · Curate and prove the platform Wasm interpreter**
    * <a id="wasm-delivery"></a>**Entry for every child** follows M8a and the parent prerequisites below. Before credible supply, limit work to contracts and independent interfaces. Q34g-i owns the shared definitions. Once they land, dispatch ii through vi by module. Use one feature key across the definition, validator, handler, proof cases and corpus so a missing case is visible before integration. Each owner extends the same pinned semantics with its assigned cases and supplies executable handlers or validation, refinement and confinement lemmas, limits, poll costs, positive cases and refutations. Test interactions as each pair lands. The final proofs consume every case.
    * **Research handoff:** The [Wasm handoff](docs/implementation/contracts/wasm-execution.md#mathematical-research-handoff) records representation and cost limits for possible internal candidates; any selected engine change still belongs to the complete refinement and polling proofs here.
    * **Start:** the [U-15/U-16 scope](docs/assurance/unassigned-proof-map.md#4-wire-formats-the-wasm-guest-and-the-radio-reference-machines), the locked prover, selected upstream licences read at incorporation and the [application-host contract](docs/implementation/contracts/application-host.md); broad implementation additionally consumes a credible supply verdict from Q10-i. **Owns:** both U slices, pinned guest semantics, verified bounded binary validation, pure interpreter soundness and robust confinement over complete Core 3.0 and the host-import relation (R-14-013a through R-14-013d), plus resumable bulk/init/growth operations, explicit bounded guest stacks and the resource-failure refinement R-14-013g needs. Each general instruction, including complete SIMD through exact scalar fallback, carries the baseline refinement and checked cost obligations; Q34j owns added optimization cases. **Check:** every Core 3.0 instruction/type has a pinned definition and proved executable case; malformed encodings, stale module/binding identity and forged imports fail; numeric/SIMD and array operations reach the theorem without additional axioms; suspension exposes no partial language state; the proof gate reports exact assumptions. **Join:** Q34f's host, Q34d's native poll checks, Q50c's exact-module object proof on all production routes, the deferred browser's later reuse, and row 25's independent specification review.

    * **Reuse and estimate basis:** own the [shared official/wasm-tools corpus](docs/implementation/contracts/wasm-execution.md#shared-upstream-corpus) and qualify its feature mapping, adapter and minimized disagreements once. Persist raw modules and reconstruct prepared IR after restart; immutable in-session reuse is a Q34j option, and no second persisted-IR serializer/validator is commissioned. The child estimates include source qualification and local adaptation and gives no second discount to WasmCert, Iris-Wasm or SpecTec. Q34j retains the separate acceleration allowance. Compare [CertiGraph's client API and graph/marking lemmas](docs/assurance/proof-reuse/parsers.md#guest-collector-proof-starting-point) against one real guest root-publication/collection client before fresh lemma authoring. Record the exact assumptions, bounded nonmoving/resumable fit and representation correspondence; a paper or foreign collector supplies no completed local proof or further saving.
    * The [selected execution representation](docs/implementation/contracts/wasm-execution.md#selected-execution-representation) starts with bounded general decoded/slot execution, immutable indexed dispatch, explicit bounded stacks, required numeric/capability separation, exact current-length memory checks and bounded module reclamation. Prove every general instruction and its traps, root publication before GC/calls/yields, resumable operations and all native poll intervals. Register windows, hot-local variants, fusion, constant/copy propagation, caches/reuse, specialized representations and performance-only batching/locality tuning belong to Q34j after the baseline MVP checkpoint. An option adds no trusted optimizer, direct-threaded code-pointer buffer or separate performance-only equivalence checker; absent refinement keeps it unshipped.
    * The estimate covers the 3.0 compatibility curation target and per-feature matrix: typed references/tail calls, memory64/table64 and multiple memories, exceptions, deterministic numeric profile and bounded nonmoving guest GC. Prove root enumeration, cyclic traversal, reference identity, host-root publication, exhaustion and resumable collection in the same engine theorem. Upstream definition/proof gaps remain named blockers for the affected features; development subsets close neither this item nor the full-Core first-release gate. All guest type forms within quantitative limits are supported; exact scalar fallbacks retain SIMD coverage. Limits cannot conceal missing features. This is language compatibility work, not a new performance-only proof artifact.
    * [ ] **Q34g-i · Qualify the semantic sources and freeze shared interfaces**
      * The [host outcome rule](docs/implementation/upstream-prs.md#upstream-50) distinguishes a void return from a call with no possible behavior. The [mixed scalar and vector cases](docs/implementation/upstream-prs.md#upstream-51) connect validation to control flow and SIMD. Both belong in the shared feature mapping if applicable to the chosen edition.
      * [Q34g-i-a](docs/implementation/completion-log.md#q34g-i-a-bind-the-first-suspended-import-fixture) binds the first suspended-import fixture to its exact bytes and runner settings.
      * [ ] **Q34g-i-b · Qualify the pinned semantic sources, runner and interfaces** · 72.5 h, range 46–99 · X
        * **Start:** the bound suspended-import fixture, U-15/U-16's source inputs and the parent contract. **Owns:** the source, terms and locked-prover decision, pinned edition, feature and gap map, shared fixture runner and reducer, and decoded records, typed state, imports, root publication, trap and suspension interfaces. **Check:** replay the shared fixture on the reference interpreter and reconcile disagreements. Exhibit suspension and return and a rejected binding on the selected semantic interface. **Join:** the remaining Core corpus, Q34g-ii and Q34g-iii. WAH remains an optional host comparison. Return an incompatible dependency for pricing before relying on it.
    * [ ] **Q34g-ii · Prove bounded binary validation and preparation** · 72 h, range 44–100 · X
      * Compare the lowered checker on the shared case before and after dropping the live root map. Check the local decoder, type and branch evidence independently of WAH's internal representation.
      * Own the Core binary grammar, types, validation and immutable handler indices. Prove the raw-byte to decoded-program relation, branch targets and work and space bounds. Refuse malformed lengths, invalid names and types, mixed-width errors and excess expansion before execution.
    * [ ] **Q34g-iii · Prove control, calls, exceptions and import transitions** · 80 h, range 48–112 · X
      * Replay the suspended import under one activation and request identity. A repeated callback must consume the pending response exactly once. Cancel before resumption and refuse the retired continuation without a second effect.
      * Own explicit stacks, typed joins, direct, indirect and tail calls, unwind and host boundaries. Check nested returns, tail-call cycles, forged or retired imports, exhaustion and exceptions across live references. Join the root interface with vi and the host relation with Q34f.
    * [ ] **Q34g-iv · Prove numeric and SIMD execution** · 70 h, range 44–96 · X
      * Own concrete scalar, vector and relaxed-operation choices under the pinned deterministic profile. Prove exact scalar fallback, bit results, traps and separation from native authority. Use the shared signed-zero, overflow and differing dot-product cases.
    * [ ] **Q34g-v · Prove memory, table and bulk operations** · 60 h, range 36–84 · X
      * The [proposed WasmCert list model](docs/implementation/upstream-prs.md#upstream-54) could supply a reference for overlap and failed writes. U-15 owns its assumption audit. The device implementation still needs to preserve those results across bounded steps.
      * Own instantiation, segments, current bounds, multiple memories, 64-bit indices, growth and resumable bulk work. Check aliasing, overflow, exhaustion, cancellation and suspension without partial language effects. Supply table mutation and backing changes to iii and vi.
    * [ ] **Q34g-vi · Prove reference and collector behavior** · 104 h, range 64–144 · X
      * Collect while the shared call has both an operand-stack root and a host pin. Compare reachability after completion, cancellation and final release. Reject a second release. Exercise allocation refusal before any import effect.
      * Own typed references, arrays, identity, roots and bounded nonmoving collection. Check cyclic graphs, host-held roots across calls and yields, exhaustion and stale references through reclamation. Use the parent's real root-publication client to decide lemma reuse first.
    * [ ] **Q34g-vii · Close the full language and both engine theorems** · 86 h, range 52–120 · X
      * Integrate the handlers, lower the engine and check the complete U-16 inventory against the pinned edition in both directions. Discharge every cross-family premise, including suspension during growth, unwind with live roots and mutable imported tables. Check both full theorems, exact assumptions, bounded native stack and Q34d poll evidence. Join the independent row 25 review, Q50c object judgment and Q34f host. Any uncovered feature blocks acceptance.

  * [ ] **Q34h · Build and qualify the resident guest-bundle producer**
    * **Entry for every child** follows M8a and the parent prerequisites below. Use the pinned bundle, Core and import interfaces to start beside Q34g. The native qualification slice controls expansion. After it passes, separate source and library work from native resource and admission work, with one owner for shared compiler changes.
    * **Research handoff:** The [Wasm producer handoff](docs/implementation/contracts/wasm-execution.md#mathematical-research-handoff) and [resident-pass comparison](docs/performance/toolchain-residency.md#research-leads-for-bounded-resident-passes) identify prospective graph/index algorithms. Qualify actual producer semantics and finite resource use before integration.
    * **Start:** the landed [application-host contract](docs/implementation/contracts/application-host.md), pinned Core 3.0/bundle/import interfaces and the source profile selected at entry. Broad implementation additionally consumes a credible supply verdict from Q10-i. Source adaptation and host-side conformance preparation proceed beside Q34g; target residency waits for the native path. **Owns:** selection and publication of one supported source-language profile, its source-to-Wasm backend, bundle construction and bounded on-device compiler integration. The guest producer is itself admitted native code with no executable-memory or wiring authority; an upstream host compiler or a Wasm backend available on another machine does not meet residency. Read selected licences at incorporation. **Check:** offline local source and a changed source build bundles that Q34f validates and runs; unsupported source features and excess compiler resources return bounded diagnostics; source, dependencies, configuration and output identities are recorded. Check reproducible output and guest conformance. Join the exact produced objects to the production object-safety judgment before execution. Any source-correspondence claim needs its own checked theorem (R-14-005). Report compiler working set and cold/reused build time separately from host launch. **Join:** M1's certifying native producer/admission path and Q34g's proved full Core 3.0 engine, then Q34f's end-to-end demonstration and R-18-004e's release prerequisite; M1.10/M6.10 retain the native producer and successor-generation work.

    * **Reuse and estimate basis:** qualify [xcc's native wcc route](docs/implementation/contracts/application-host.md#resident-producer-starting-point) before writing a frontend, preprocessor, Wasm emitter or linker. Use its declared source subset and required library closure; omit browser packaging and other architecture backends. WCPL is a fallback only after a named wcc refusal, not a second simultaneous port. The retained range carries qualification, native CHERI/ABI/resource/TAL adaptation and producer-specific tests; any selected specialization scope is separated and re-priced at entry without an assumed saving. Shared core conformance tooling stays charged to Q34g. A failed native admission or bounded-resource trial returns a separately priced prerequisite before expanding the port. This is an engineering forecast, not measured porting productivity.
    * The resident compiler targets standard Core 3.0. External producers may supply unchanged standard bytes and detached object evidence. SIMD remains part of full-engine acceptance. Record the source/flags/module identity for Q34f's scalar and vector comparisons; no private prepared-data format becomes a guest dialect, and no producer optimization establishes source correspondence or guest object safety by itself.
    * The [untrusted Wasm-to-Wasm specialization path](docs/implementation/contracts/wasm-execution.md#remove-a-nested-language-interpreter-at-build) belongs to Q34j after the baseline checkpoint and its selection gate. Without selection, record `n/a` and deliver the ordinary native source-to-Wasm bundle producer. A selected specialization tool may run as a guest beneath that producer; retain the inner interpreter's dynamic fallback and compare observable results. Bound initialization, specialization, output growth and cancellation; preinitialized output is fully validated ordinary guest data with fresh activation authority. Read selected licences and complete the required engine proofs before shipment. At the first native qualification slice, record the [future guest-producer review](docs/implementation/contracts/application-host.md#resident-producer-starting-point) against actual CHERI/ABI/TAL porting costs; that review grants no current route change or guest-object-safety equivalence.
    * [ ] **Q34h-i · Qualify the native compiler on one changed application** · 40 h, range 20–60 · X
      * Publish the supported profile and required library and tool closure. Run the first native qualification slice and future-route review specified above. Check the original and changed-source builds, imports, working set, native admission and bounded refusal on this slice. A failed port returns the precise prerequisite for pricing before widening.
    * [ ] **Q34h-ii · Complete the source and bundle producer** · 48 h, range 24–72 · X
      * Supply [detached access witnesses](docs/implementation/contracts/application-host.md#detached-object-evidence) or the inputs for local reconstruction alongside unchanged standard bytes. A [proposed wcc link map](docs/implementation/upstream-prs.md#upstream-58) could identify static data locations. Q50c checks the bytes and the independent allocation contract. A producer annotation alone cannot authorize execution.
      * Extend the selected frontend, library closure, emitter and linker to the declared profile. Check reproducible bundles, source and dependency binding, unsupported-source diagnostics and output conformance through Q34g's runner. Supply exact modules and adapter identities to Q50c.
    * [ ] **Q34h-iii · Admit the resident compiler and verify its resource bounds** · 52 h, range 26–78 · X
      * Own CHERI and ABI adaptation, recursion, allocation and poll bounds and native TAL evidence. Check the actual producer against M1's admission path, including resource overruns and refusal of executable-memory or wiring authority. Recheck the integrated Q34h-ii producer before admission.
    * [ ] **Q34h-iv · Reproduce the admitted edit and build workflow** · 20 h, range 10–30 · X
      * Join ii and iii on device. Rebuild original and edited applications offline with the admitted compiler. Bind Q50c evidence before execution and run the bundles with Q34g's proved engine in Q34f's host. Report all parent identity, conformance, resource and timing results separately from launch.
  * [ ] **Q34i · Compose isolated desktop domains and price their pool split**
    * `Q34i-i` delivers the domain composition rule, admission refusals, contract check, two-domain Gallina isolation proofs, and additive pool accounting; `Q34i-ii` retains the first-release roster pricing once roster capacity operands land.
    * [ ] **Q34i-ii · Price the composed first-release desktop roster across isolated principals** · 3 h, range 1–5 · I
      * **Start:** landed `Q34i-i` (`price_pools` and `IsolatedDesktop.v`), accepted first-release static roster and resident-byte footprints, and R-18-004b's supply and exclusivity operands. **Owns:** executing exact rational headroom and additive pool capacity pricing for the first-release desktop roster's distinct principal envelopes and their transition peaks while holding the general domain's floored pool unchanged. **Check:** general domain pools match their unchanged floor and the combined first- and second-class demand with isolated applications clears R-18-004b comparisons. **Join:** Q34e for focus dispatch and input-to-response measurements alongside isolated domains, and Q10 for product judgment.

  * [ ] **Q34j · Select and qualify post-MVP interpreter acceleration** · 160 h, range 92–228 · X · after the M8a gate and the minimal Wasm workflow checkpoint
    * **Start:** M8a and Q34f/g/h's complete-language functional/proof/resource/yield baseline, with its versioned performance and memory results recorded. Product-target misses may select an option after that checkpoint; they remain release failures until resolved. No optional acceleration uses a spare pre-MVP lane. M8b is required only for a selected measurement tier that consumes RTL. **Owns:** the [post-MVP selection gate](docs/implementation/contracts/wasm-execution.md#selection-gate-for-optional-acceleration), with separate selection of register-window/hot-local families, fusion/propagation, caches/reuse, numeric/SIMD acceleration, service batching/locality, whole-loop handlers and producer specialization. **Check:** a measured workload need, finite budget/stop condition and priced scope precede each implementation; unchanged full Core 3.0, both engine theorems, exact traps, root/lifecycle correspondence and native resource/poll bounds pass for every shipped form. Reuse the baseline corpus and capture identities; test targeted ablations and relevant interactions only for selected families. Unselected options are `n/a` and create no build or comparison obligation. **Join:** Q34e and Q10's unchanged final product targets. Minimal functionality does not waive a release limit.
    * **Estimate basis:** 80–200 h engine representation/refinement and 12–28 h host/producer comparison are reserved from the former Q34g/Q34f allowances. Their 92–228 h sum is conditional planning scope, not a measured saving or permission to execute every option. Reprice the actual selected family, dependencies, integration and fallback before entry; the baseline cells and this cell never charge the same work. An empty selection leaves this allowance unspent. Ordinary native producer qualification stays in Q34h.

* [ ] **Q35 · Qualify the trusted C's proof routes at the locked prover**
  * R-05-001 puts the whole TCB on verified C compiled by CHERI-CompCert, R-07-051 keeps the kernel's cold paths there, and R-06-012, R-10-008 and R-18-026 name VST/Iris as that route's program logic. [Q35a's record](docs/implementation/completion-log.md#q35a-record-the-verified-c-routes-blockers-and-assign-the-authored-c) finds no VST configuration qualified at the locked prover: the gate refuses the axioms and parameters a Clight development loads, VST's theorems are stated over another Clight than the one the contained compiler consumes, and the backend beneath it carries no correctness proof yet. R-07-050 and R-05-023a already require the other route, a proof over the emitted Sail term in the one Iris-over-Sail logic, for the fast path and for every post-CompCert step. This item commissions that route's canonical term and its logic's reviewed breakdown, trials it on two live cold executive functions whose Gallina counterparts are whole definitions, one loop-free and one whose nested loops call it, and reads the source-level foundations beside it, where [Q35e's record](docs/assurance/c-refinement-foundation-qualification.md) finds none that passes the gate unchanged. C stays the source language on both.
  * **No register entry moves here, and no single act chooses between the routes.** The review gate decides on measured routes entry by entry: adopting the binary-level route beyond the fast path is Q35d's act below; admitting the axioms either route's proofs load amends R-06-011, or the *Ax* ledger together with R-05-162a's class list, under R-05-164; admitting a source-level program logic over a chosen C semantics is an R-05-020 record (F-464); and a foundation over a C semantics other than the CHERI-C/CompCert anchor's one artifact also amends R-05-019's anchor list or is refused under R-05-019a. The checkers, L0, the filesystem and the firmware stay on the source-level route their entries and this plan name unless a register act names them. R-05-001's compiler certificate rests on the contained backend's correctness proof. [U-26](#u-26) decides the instrument that the separate R-05-026 correspondence and R-07-050 fast-path work will use (F-466).
  * **The other authored C keeps its owners.** M6.1b owns the supervisor's Lustre producer under R-12-002: M6.1b-iii's normalization clears the alignment refusal M6.1b-i met, and M6.1b-iv rewrites the Clight `switch` the accepted route then refused. The copy service is contained code whose R-12-002 safe-Rust obligation stays with the deferred certifying Rust toolchain. The firmware's hash and signature verifiers are trusted C on the source-level route, whose foundation the review gate chooses from Q35e's record, unless a register act moves them to the binary route by name; Fiat-Crypto keeps the field arithmetic it derives.
  * [ ] **Q35b · Emit and identify the canonical machine term**
    * [Q35b-i](docs/implementation/completion-log.md#q35b-i-identify-and-reproduce-the-primary-hart-0-sail-emission) accepts the source-bound emission, independent reproduction, initial axiom inventory and decision to keep generated terms outside Git.
    * **Whole-term checkpoint:** [Canonical hart-0 replay](docs/assurance/sail-rocq-emission.md#canonical-candidate-replay) strictly compiles the untouched term with private tag-outcome support, measures the object and matches the recursive kernel context to the 31 R-06-011-admitted floating-point axioms by name (F-480 closed). Production support qualification and consumer closure on qualified support remain open. [The earlier refusal](docs/assurance/canonical-machine-term.md#9-the-whole-term-compile-refusal) retains the tag-write diagnostic for the earlier support.
    * These children own [the proof map's U-21](docs/assurance/unassigned-proof-map.md#7-the-next-slices). Q35f owns the model and configuration changes, Q35g owns the support changes, and Q35o owns emitter compatibility.
    * Nine findings:
      * **F-477, closed:** terms fix composition and hart identity. Primary hart 0, V hart 6 and RoT hart 15 emit distinct terms; the Tier-A amendment to [R-05-019b](docs/requirements-register.md#5-languages--verification) admits one canonical emitted term per distinct shipped composition from the shared frozen Sail model sources and locked toolchain. This record identifies the primary hart-0 term.
      * **F-478, closed at Q35f:** CMake's generated configuration differed from the frozen profile in 19 of 254 leaves. The repaired target reads the primary composition; `run.py model rocq` refuses another.
      * **F-479, closed at Q35f:** Sail 0.20.2/0.20.3 ignores `rocq:` extern keys. Spelling four integer quotient/remainder bindings `coq:` removes their axioms.
      * **F-480, closed:** 31 called floating operations lack pinned definitions: SoftFloat 3e single/double arithmetic, FMA, square root/conversions and adopted bfloat16 conversion. Q35f checks eight comparisons against SoftFloat through Sail's float library, gives sixteen half-width names internal-error bodies and deletes nine unused conversions/roundings, leaving those 31 as the whole term axiom list. The Tier-A amendment to [R-06-011](docs/requirements-register.md#6-trusted-computing-base) under R-05-164 admits those 31 named axioms solely for the emitted canonical Sail term and proofs loading it.
      * **F-481, open:** `rocq-sail-stdpp` 0.20.2/0.20.3 loads five unused Stdlib Reals/`Eqdep` axioms outside the empty declared set. Q35g removes them when loaded without `SailStdpp.Real`; F-777 closes that import, but exact closure still needs production carriage (F-778) and consumer acceptance, or an R-05-164 act.
      * **F-482, closed:** the emission's MD5 map omitted eleven of 132 project sources. The bundle generator now emits the complete project source listing with SHA-256 identities, bound to project file and bundle bytes. K-88/context retrieval refuse omitted-source edits; guest comparison regenerates both artifacts.
      * **F-483, production carriage open:** 0.20.3, [published 2026-09-28](https://github.com/rocq-prover/opam/pull/3872), retains 0.20.2's published `rocq-core` exclusion of 9.3 despite its source opam file omitting that bound; it pairs with locked Sail 0.20.3. Q35g compiled all 30 `src-stdpp` modules unchanged at Rocq 9.3.0. The guide permits qualified immutable source instead of release waiting, but the actual trial retains strict-source and axiom refusals.
      * **F-484, resolved on the canonical candidate:** Q35o's emitter adds explicit `Proof` openings. The [strict Rocq 9.3.0 replay](docs/assurance/sail-rocq-emission.md#canonical-candidate-replay) compiles both canonical files on private support without the stock emitter's diagnostic. Hosted emitter qualification and the production-support compile remain required.
      * **F-485, closed at Q35f:** block-device trace/input/persistence and terminal-write hooks were four uninterpreted monadic axioms. The term now models the machine without its host; the record compares this with emulator statements and Q35c states what the logic observes.
    * [ ] **Q35b-ii · Qualify the canonical term on production support** · 8 h, range 5–11 · X
      * **Start** with Q35b-i's identity and the current frozen model, Q35o's qualified emitter and the support qualified by Q35n and Q35q under [the opam guide](tools/opam/README.md). **Owns** the production-supported consumer compile, exact assumption audit, compiled size and refreshed [canonical-term record](docs/assurance/canonical-machine-term.md). **Check** regeneration with the bound Sail version, flags, configuration and source/output digests, including a seeded change on the selected configuration that changes the digest. Compile under the locked prover and read the recursive kernel closure. Classify each undeclared axiom from the model or support, assign removals with their owners and record any required R-05-164 act. Bind sizes and judgments to the exact inputs and revision. **Join** Q35c, Q35d, U-24 and U-26 on the accepted term. The opam carriage owner owns switch-lock changes.

  * [ ] **Q35d · Trial a binary-level proof of compiled cold-path kernel C against the Sail term** · 28 h, range 16–40 · X
    * **Block replay.** Try [Theorem Labs' reflective plan checker](docs/assurance/proof-reuse/languages.md#instruction-rules-and-reflective-replay) on the first straight-line block before writing per-site tactics. Require progress to the named exits. A plan truncated immediately before the return must fail, even when its prefix replays. Keep the loop invariant and relocation trial.
    * **Selected integration recipe:** adapt [GarageDoor's composed machine-code proof structure](docs/assurance/proof-reuse/systems.md#sys-garagedoor-a-composed-software-image-theorem-with-explicit-machine-entry-conditions) for byte installation, constructed initial state, linked contracts and the machine invariant before designing a separate recipe. [The displaced fresh recipe](docs/background/architectural-alternatives.md#machine-code-composition-proof-starting-point) is retained as an alternative. The local term, argument capabilities, refutations, loop invariant and relocation measurements still require the acts below; the donor's RV32IM theorem and extensionality assumptions are not imported as premises. Acquisition and adaptation remain within this cell; its range is retained because source inspection has removed none of those acts.
    * **Dispatch. Start:** Stage 0 starts on Q35b's term with its identity and closure alone. The contracts also need Q35c's landed breakdown; the unary-safety increment and the `byte-instance` laws it proposes, each landed in its own cell; the logic route that breakdown records, read with Q2b's comparison where that has landed; and the kernel's released bytes in [the corpus member](corpus/kernel-instance.s) with the accepted contained compiler build that produced them. **Owns:** two function contracts over the emitted term and their proofs, `vos_slot_disjoint` against [CyclicExecutive.v](proofs/CyclicExecutive.v)'s `disjoint` and `vos_frame_pairwise_disjoint`, whose nested loops call it, against `pairwise_disjoint`; their refutations; and one measurement record. Each precondition names its argument capabilities at the compiled layout, the stack and return capabilities [the purecap ABI](docs/implementation/contracts/purecap-abi.md) names, and a non-wrapping `offset + width` for every slot record read: for `vos_slot_disjoint`, two tagged, unsealed, readable capabilities each covering one slot record; for `vos_frame_pairwise_disjoint`, one tagged, unsealed, readable capability covering exactly the frame record, with no bound on its slot count. Each postcondition returns through `cra` with the Gallina value in `x10` and the frame the ABI states, the second's value being `pairwise_disjoint` over the first `min slot_count VOS_MAX_SLOTS` records as the kernel header states. It owns neither the logic, the instruction rules, the byte laws, Q35b's axiom removals, R-07-050's fast-path proof, U-26's instrument nor any change to the C or the backend. **Check:** the clauses below, by focused `rocq c` and whole-environment `rocqchk` runs at the locked prover with the term's support library as the opam guide directs and the Iris instance Q35c selects; a file enters `proofs/` only after the proof switch carries both without holding it below Rocq 9.3.0. **Join:** the register act below; U-26's record type; R-07-050's owner once placed, which reuses the contract shape, the byte binding and the measured figures.
    * **Stage 0:** reduce the emitted term over `vos_slot_disjoint`'s exact bytes from constructed entry states for overlapping, touching and separated slot pairs, each result equal to Gallina `disjoint`, recording time and peak memory. The entry-state harness is authored here.
    * **Reject conditions, each recorded with its measurement:** Stage 0 exceeds 30 minutes or 16 GB, or stalls at any irreducible term other than an axiom Q35b classifies as removable; the first contract exceeds 12 attended hours or 10 minutes of checking; the second exceeds 16 attended hours or 10 minutes of checking; the first contract fails to re-check unedited after a measured relocation of its bytes; or the review gate refuses the R-05-164 act for an irremovable axiom the closure carries.
    * **Stop conditions, which leave the item open at its recorded stage and return the gap to its owner:** a reduction or closure reaches an axiom Q35b classifies as removable, which returns to Q35b's proposed removals; the closure carries one Q35b records as irremovable while the review gate's R-05-164 act is pending; or an instruction either function uses has no rule in the landed increment, which returns to Q35c's proposed cells.
    * **Done when:** either a reject condition holds, which is the reject verdict, or all of the following hold, which is the adopt verdict: both contracts check; their exact assumption closure is recorded and compared by name with R-05-164's declared set; each refutation fails as stated, the two field offsets swapped, an unsigned comparison inverted, the inner loop's compiled capacity bound, alone or with the outer one, raised past the frame record's slot capacity, and an untagged slot or frame capability trapping; a wrapping `offset + width` witness shows the 64-bit result departing from the `nat` definition, so that premise is necessary; the loop proof is an invariant over the slot count and not an unrolling of the compiled bound; and a recompilation at another `VOS_MAX_SLOTS`, with each function's byte and address changes measured and, where the first contract's bytes do not move, a relink at another text base that moves them, records the edited lines, hours and share that re-checked unedited. The note states the verdict with the figures under Measures.
    * **Measures:** per contract, instruction and mnemonic counts with their predicate and revision; proof-script lines and proof-term size per instruction, split into per-instruction steps and function glue; `rocq c` time and peak memory, `rocqchk` time and attended hours; and how much of the first contract's reasoning the second reuses. The corpus is unoptimized, so M1.3's transforms may change these bytes; the recompilation measures re-proof, not an optimized build.
    * **Adoption is a Tier-A register act:** amend R-07-051's acceptance, which reserves direct binary-level proof for the hot path, with its prose co-read; amend R-07-049's statement of the kernel proof's residual for the paths the act moves; extend R-05-023a's one-logic clause to these proofs; where the instruction rules come from a direct-over-term route rather than R-13-016's Katamaran route, amend R-13-016 in the same act; take the R-05-164 act for every undeclared axiom the trial's closure carries; and fill the coverage cells any new entry creates. A logic other than R-13-017's needs R-05-020.
    * **Estimate basis:** byte binding and entry states 1–2 h, Stage 0 2–4 h, contract statements with layout, capability and overflow premises 3–6 h, the first contract 4–10 h, the second with its invariant 4–12 h, refutations 1–3 h, the recompilation measurement 1–3 h. The range excludes Q35b, Q35c, the logic's establishment and every instruction rule and byte law, which are priced at their owners or `unpriced`, and credits no source reuse.
  * [ ] **Q35k · Establish the first unary-safety increment over the canonical term** · 40 h, range 24–56 · X
    * **Reuse** the [instruction-family method](docs/assurance/proof-reuse/languages.md#instruction-rules-and-reflective-replay) for the kernel rules. Prove the parameterized step once. Recheck the PC, operands, guards, branches and framed resources at every site. U-26's [paired byte controls](docs/assurance/encoding-validation.md#local-checks-and-first-instance) distinguish shared operands from a different capability register at the next instruction. Proofs for the copy service belong to [production admission](#production-admission-foundations).
    * **Dispatch. Start:** Q35b's strictly compiled exact term and closure, Q35m's compatible carried dependencies, U-08, and the separately scoped, priced and landed selected-subset μSail/trace agreement required by [the breakdown](docs/assurance/machine-logic-breakdown.md). **Owns:** the finite canonical hart-0 state, code/tag/register rules and ABI rules for the two actually decoded Q35d functions, with their unary adequacy constants. **Check:** the breakdown's section 5 satisfiable entry witnesses, well-formed refusal cases, strict compile, exact assumption audit and hosted fresh kernel evidence; a second semantic anchor or an unproved translation premise does not pass. **Join:** Q35d's function proofs, Q35l's concrete byte laws and the machine-logic hardening owner. Full agreement and the remaining theories are separately owned, unpriced work, not part of this increment.
    * **Estimate basis:** language/state instance 6–14 h; finite arithmetic/trap rules 8–22 h; ABI/adequacy 6–14 h; witnesses and audit 4–6 h. Class X: accepted canonical-term and translation foundations are prerequisites.
  * [ ] **Q35l · Establish the concrete byte-instance laws for the cold-path trial** · 24 h, range 14–34 · X
    * **Dispatch. Start:** Q35k's landed instance, the exact Q35d image/ABI and Sail clauses, and [the breakdown's byte contract](docs/assurance/machine-logic-breakdown.md#5-proposed-finite-cells-and-prerequisite-boundaries). **Owns:** byte representation and initialization, read/write, stored capability cells, bounded advance and tag-granule memory framing for the trial. **Check:** inhabited empty/boundary/partial-initialization cases and wrong-offset, permission, tag and wrap refusals, exact assumption/kernel evidence; the second function reads min(actual slot_count, VOS_MAX_SLOTS), without an artificial bound on its input; overlapping tag granules do not receive a disjoint-byte frame. **Join:** Q35d and Q2b's concrete instance comparison. General resource, concurrency and full byte-library hardening remain outside this finite scope.
    * **Estimate basis:** representation 3–7 h; reads/writes 5–13 h; advance/frame 4–10 h; witnesses/audits 2–4 h. Class X: the selected logic and actual tagged memory interface decide the laws.
  * [ ] **Q35n · Trial strict Sail support at the locked prover**
    * [Q35n-i](docs/implementation/completion-log.md#q35n-i-complete-the-bounded-strict-sail-support-source-trial) accepts the strict source result and its bounded cold inventory refusal.
    * [ ] **Q35n-ii · Qualify cold Sail support export and independent re-import** · 2 h, range 1–3 · X
      * **Start:** Q35n-i's immutable source recipe, unchanged lock and frozen readings, and Q35q's complete hosted native inventory and recursive kernel audit. **Owns:** the deterministic [hosted cold source campaign](tools/opam/sail-compatibility.md#standalone-hosted-source-campaign). **Check:** clean package builds and tests, strict support compiles, frozen readings, exact assumptions, recursive kernel checks and corruption controls pass on both fresh runners. The second runner re-imports the first runner's same-run snapshot into an empty root and exports byte-identical evidence with its exact notices and patches. **Join:** Q35o, Q35p and Q35b's canonical consumer before production carriage or a switch lock change.
  * [ ] **Q35o · Qualify canonical Rocq emission compatibility**
    * [Q35o-i](docs/implementation/completion-log.md#q35o-i-check-the-canonical-rocq-syntax-candidate-on-private-support) accepts the local syntax candidate and its frozen comparison on private support.
    * [ ] **Q35o-ii · Qualify the canonical Rocq emitter on a cold hosted runner** · 1.5 h, range 1–2 · X
      * **Start:** Q35o-i's source-bound syntax candidate and frozen readings, and the [hosted emitter check](docs/assurance/sail-rocq-emission.md#remaining-acceptance). **Owns:** the cold rebuild and full canonical regeneration verdict. **Check:** authenticate the paired release and patch, bind stock and patched emissions to the exact frozen comparison, and require both canonical candidate files to reproduce byte for byte on repeat. Refresh the readings and locked strict compile if their inputs change. Retain the first unsupported emitter or semantic change without editing the generated definitions or changing the acceptance compiler. V2 and custom concurrency modes remain outside this qualification. **Join:** Q35n's qualified support, Q35p-ii's semantic qualification and Q35b-ii's complete consumer compile, closure and size.
  * [ ] **Q35p · Qualify the canonical memory and tag primitive bindings**
    * [Q35p-i](docs/implementation/completion-log.md#q35p-i-check-the-v1-tag-binding-and-caller-bridge-on-private-support) accepts the private V1 source extension, executable interpretation and emitted-caller bridge.
    * [ ] **Q35p-ii · Qualify the V1 tag bindings on the production-supported canonical term** · 5 h, range 3–7 · X
      * **Start:** Q35p-i's native binding evidence, the [tag-outcome contract](docs/implementation/contracts/canonical-tag-outcomes.md), Q35o-ii's hosted emitter verdict and Q35q/Q35n-ii's census and cold support qualification. **Owns:** the final native distinguishing controls, exact input and output bindings, independent review and consumer handoff. **Check:** rebind the immutable patch, all seven binding readings, frozen support comparisons, executable agreement, native controls and exact assumption evidence to the selected qualified support. Require the [sequential emulator isolation check](docs/implementation/contracts/canonical-tag-outcomes.md#emulator-isolation-check) on matching inputs. Retain the original limit of twelve checks or thirty active minutes and return the first unexpected semantic incompatibility to its owner. **Join:** Q35b-ii's strict whole-term compile, exact closure and size on qualified support. Production carriage and any switch-lock change require their existing acceptance.
  * [ ] **Q35q · Qualify the native Sail support declaration inventory** · 10 h, range 5–15 · X
    * **Checkpoint:** Candidate six passed the full support graph with its native readings and resolver joins, and the independent three-root positive control. All twelve corruption cases still require a complete replay after the interrupted seventh attempt. The [hosted source campaign](tools/opam/sail-compatibility.md#standalone-hosted-source-campaign) uses the locked Python tools environment and one complete positive census per control replay. The [control contract](docs/implementation/contracts/sail-support-census.md#control-only-completion) binds the exact inputs and cumulative limits. The [hosted performance follow-up](#native-sail-census-validation) owns the missing comparison inputs and replay measurement.
    * **Dispatch. Start:** Q35n's retained hosted inventory refusal, its exact 29-module recipe and [the native inventory contract](tools/opam/sail-compatibility.md#native-support-inventory-prerequisite). **Owns:** a native canonical-name and module-membership census and the narrowly qualified support adapter; explicit alias, functor-result, sealed-field and empty-module provenance. **Check:** every printed row is accounted for, every owned declaration receives its exact assumption audit, and real hosted inputs join the recursive kernel check; valid owned and proven alias-only/zero-declaration controls pass, while foreign, ambiguous, missing, duplicate and unproved-empty cases refuse. Keep the common inventory guard, strict flags, exact allowed axioms, locked packages, source semantics, prover and project lock unchanged; do not manufacture a prefix or drop an unrecognized row. The initial three-check/twenty-minute metadata step is exhausted; [the census continuation](docs/implementation/contracts/sail-support-census.md#census-continuation) commissions the remaining bounded native, adapter/control and hosted steps, with retained refusal at its limits or an uncommissioned native form. **Join:** Q35n's cold export/import qualification and Q35b's independently owed canonical consumer acceptance.
    * **Estimate basis:** bounded native provenance diagnosis 1–3 h; adapter and refusal controls 0.5–1.5 h; independent review and hosted handoff 0.5–1.5 h; the module census extension adds native grammar/classification 1–3 h, canonical implementation connections 1–3 h and controls/evidence 1–3 h. The combined range is 5–15 h. Unattended runtime, further unsupported forms and Q35n's snapshot campaign remain outside this estimate; a retained refusal does not close the item.
* [ ] **Q39 · Build the contained compiler in a locked prover switch and bind its toolchain identity**
  * [Q39-i](docs/implementation/completion-log.md#q39-i-qualify-the-locked-compiler-pair-and-target-consumers) accepts the two sealed qualification builds, exact audits, and bound consumer replays.
  * **Private copy decision:** The user owns the choice of a private backup or remote for the contained compiler source under M1.1a's containment terms. Q39's check consumes no such copy. F-521 retains the decision.
  * Finding: **Rocq 9.3.0 had two cofixpoint guard inconsistencies (F-565).** [Rocq 9.3.1](docs/implementation/upstream-prs.md#upstream-r-2) carries both fixes. The hosted comparison passed the [guard regressions](docs/implementation/evidence/opam-20261224/rocq-regressions.md#release-tests) on the selected release.
  * Finding: **Rocq 9.3.0 accepted an inductive subtyping mismatch in constructor let-ins (F-525).** The selected 9.3.1 release passed the module-subtyping regressions. The separate [serialized alias check](docs/implementation/upstream-prs.md#upstream-r-1) remains open.
  * [ ] **Q39-ii · Accept hosted validation of the locked compiler and its consumers** · 1 h, range 0.5–1.5 · I
    * **Start:** Q39-i's bound compiler and consumer receipts. **Owns:** the shared hosted acceptance review for Q39 and Q43. **Check:** passing Host CI and cold Guest CI across every lane for the settled inputs. Compare those inputs with the [compiler qualification and consumer receipts](docs/implementation/contained-compiler-port-decisions.md#consumer-qualification-and-restaging-verdict) and replay affected checks after drift. **Join:** the final shared M7.1 capture and its compiler provenance.

* [ ] **Q41a · Implement environmental sensor cells and the RoT fail-stop boundary**
  * `Q41a-i` formalizes the four sensor families, total topology coverage across `RoT`, `S0`/`S1`, and composed islands, acyclic non-self-justifying monitor dependency graphs, immutable field inequalities, software-unmaskable RoT latches, direct RoT watchdog bites, table-authorized gate intervals, power-loss reset holds, and closed attested trip events in [EnvironmentalSensors.v](proofs/EnvironmentalSensors.v) and delivers the bounded GC-free C17 topology validator and fail-stop controller (`components/env-sensors/`) under ASan/UBSan and compiled mutation controls; `Q41a-ii` retains licensed process-specific analog cells, elaborated RTL/cell integration, M3 firmware wiring, and Q6a supply gating.
  * [ ] **Q41a-ii · Integrate process-specific analog cells, RTL trip boundary and M3 firmware** · 46 h, range 24–68 · X
    * **Dispatch. Start:** landed `Q41a-i` (`EnvironmentalSensors.v`, `components/env-sensors/`), [the sensor contract](docs/hardware/environmental-fault-sensors.md), qualified foundry/cell interfaces and named process owners, plus a credible supply verdict from Q10-i before broad implementation. **Owns:** licensed analog cell families, generated total topology/field map on real RTL/cells, physical trip latch and independent RoT direct-bite/reset hold, and M3 firmware attested event wiring. **Check:** the contract's sections 2 and 4 on actual RTL/cells, including every disabling/reference/self-fault case and missing-map/field refusal; no ISA state or Sail-model change. **Join:** R1c-ii and main-core RTL integration, M3 firmware, and Q41b's physical qualification.
    * **Estimate basis:** cell selection/licensing 6–14 h; RTL/layout topology checks 6–12 h; physical detector/fail-stop boundary 10–26 h; firmware and focused checks 2–16 h. Class X: process-specific cell interfaces are external prerequisites.
* [ ] **Q41b · Qualify environmental sensor bands, placement and fault campaigns** · 56 h, range 32–80 · X
  * **Dispatch. Start:** Q41a's actual specimens, instruments, layout/process identities and [the sensor contract](docs/hardware/environmental-fault-sensors.md), plus a credible supply verdict from Q10-i before broad implementation. **Owns:** the instrument/harness qualification, allowed envelope, glitch/clock/EM/laser campaigns, all immutable bands/margins/pitch/health fields, false-trip exposure and independently reviewed refutations. **Check:** sections 3 and 6 bind exact part identities, in-band and sham negative controls, missing-field refusal and misses returned to their owner; exposure counts supply no detection probability. **Join:** physical part qualification, RTL/devicetree and M9/M9a's compatible states, without substituting for R5 memory or R5a lifetime evidence.
  * **Estimate basis:** harness 8–20 h; campaigns 12–30 h; fields/false-trip evidence 8–20 h; independent review/replay 4–10 h. Class X: physical measurements decide the fields; procurement, fabrication and lab calendar are excluded.
* [ ] **Q42a · Implement the backup object and export/restore service**
  * `Q42a-i` proves `RecoverySecret-v1` and `BackupObject-v1` round-trip/canonicity, `ExportView` exclusion of `Fresh`/`ConsentStore`/key/credential/sealed state, zero-write pre-staging restore invariants, and §5 Fresh denial in `BackupObject.v`, and delivers the bounded GC-free C17 export/restore service (`components/backup/`) under ASan/UBSan and compiled mutation controls; `Q42a-ii` retains Narcissus descriptor compilation/lowering (`U-14`) and M5.3d-ii purecap crash-cut target integration.
  * [ ] **Q42a-ii · Lower Narcissus backup descriptors and join M5.3d-ii purecap crash-cut target** · 30 h, range 22–38 · I
    * **Start:** landed `Q42a-i` (`BackupObject.v`, `components/backup/`), [the backup/migration contract](docs/implementation/contracts/backup-migration.md), accepted Narcissus qualification (`U-13`/`U-14`), typed manifest/checkpoint and schema-migration interfaces, and M5.3d-ii's user-data instance.
    * **Owns:** concrete Narcissus descriptors (`backup-object`, `backup-recovery-secret`), Fiat/Bedrock-to-Clight lowering, holder-audit closure on the composed graph, and target crash-cut/Fresh-initializer campaigns on the purecap emulator.
    * **Check:** `BA-EXPORT`, `BA-TYPE`, `BA-FORMAT`, `BA-KEY`, `BA-OBJECT-REFUSE`, `BA-STREAM`, `BA-SCHEMA`, `BA-ATOMIC`, and `BA-FRESH` on the real target artifacts with exact source/image identities and kernel-checked proofs. **Join:** M5.3d-ii, manifest owners, Q42b/Q42c, and Q10.
* [ ] **Q42b · Implement the backup and migration trusted screens**
  * `Q42b-i` proves trusted-path credential/latch gating, one-time `RecoverySecret-v1` display clearing, caveat acknowledgments, complete quoted receiver-root confirmation, and one-use witness scope in [BackupTrustedScreen.v](proofs/BackupTrustedScreen.v) and delivers the bounded GC-free C17 trusted screen module (`components/trusted-screen/`) under ASan/UBSan and compiled mutation controls; `Q42b-ii` retains live trusted-consent UI integration, credential/unlock service wiring, and purecap target execution.
  * [ ] **Q42b-ii · Wire trusted screens to live credential/consent services on purecap target** · 8 h, range 6–10 · I
    * **Dispatch. Start:** landed `Q42b-i` (`BackupTrustedScreen.v`, `components/trusted-screen/`), the backup/migration contract, credential/unlock and trusted consent services, and Q42a's operation/profile/plan identities. **Owns:** live trusted-path UI integration for backup/restore/migration flows, canonical recovery-secret entry and one-time display on real trusted output, explicit discard-loss and surrendered-freshness caveats, source confirmation of exact authenticated quoted receiver roots, and one-use witnesses. **Check:** `BA-DISPLAY`, `BA-CONSENT`, `BA-RESIDUAL` and its `BA-SCHEMA`/`BA-MIGRATE` joins on actual trusted input/output, with spoof/replay/cancel/lock controls and no app/log secret path. **Join:** Q42a/Q42c and the existing trusted consent-path owner; a mockup or stored consent record is no implementation.
    * **Estimate basis:** live trusted input/output and credential wiring 3–5 h; target integration and refusal joins 3–5 h. Class I: the contract and existing path own the decisions.
* [ ] **Q42c · Realize and prove the migration session**
  * `Q42c-i` mechanizes the `MigrationSession` mutual attestation, quote binding, root confirmation, volatile transfer, recovery-key wrap, and relay-versus-substitution matrix in `MigrationSession.v` with inhabited positive traces and §6/six-premise refutations; `Q42c-ii` retains canonical migration descriptor lowering, cryptographic reduction over the M6.9/U-20 foundation, and target protocol/enrollment/custody integration.
  * [ ] **Q42c-ii · Lower migration descriptors, prove cryptographic reduction and integrate on target** · 45 h, range 30–60 · X
    * **Start:** landed `Q42c-i` ([MigrationSession.v](proofs/MigrationSession.v)), [the backup/migration contract](docs/implementation/contracts/backup-migration.md), accepted bounded TLS/attestation/credential/context interfaces and M6.9/U-20 cryptographic foundations, Q42a's authenticated manifest/chunk stream and bounded volatile scratch, and Q42b's channel-bound witnesses.
    * **Owns:** canonical bounded migration/challenge/evidence/key-transfer descriptors, mutual protocol, cryptographic reduction over the separately owned M6.9/U-20 foundation, recipient enrollment/key wrapping, and implementation context/custody/teardown/restore joins.
    * **Check:** `BA-WRAP`, `BA-MIGRATE`, `BA-TARGET-REFUSE`, and `BA-SESSION` on the exact protocol and target artifacts, all declared replay/concurrency/relay/compromise cases, complete assumption/kernel evidence, and storage-write observations showing no retained migration object. **Join:** `Q42a`, `Q42b`, `M6.9`'s implementation/proof owners, and `CJ-ATTEST`; neither the inherited one-direction symbolic theorem nor a finite fixture closes this leaf.
    * **Estimate basis:** application record descriptors 8–16 h; cryptographic foundation connection 8–16 h; protocol/recipient enrollment/custody implementation 8–16 h; exact target/adapters/refusal campaigns 6–12 h. Class X: the selected TLS/attestation construction's actual cryptographic and context interfaces remain externally qualified premises; generic foundation acquisition retains its existing owner.

* [ ] **Q43 · Reuse validated contained compiler builds and complete audits by default**
  * [Q43-i](docs/implementation/completion-log.md#q43-i-qualify-complete-tier-compiler-reuse-by-default) accepts the focused refusal controls and a genuine unchanged default-index hit against Q39-i's compiled and audited inputs.
  * [ ] **Q43-ii · Accept hosted validation of complete-tier compiler reuse** · 0.8 h, range 0.6–1 · I
    * **Start:** Q43-i's [complete-tier replay and basis](docs/implementation/contracts/contained-compiler-reuse.md#complete-tier-default-reuse-checkpoint). **Owns:** review the hosted verdicts against the reuse controller, private validator and qualified compiler identities. **Check:** passing Host CI and cold Guest CI across every lane through Q39-ii, with the reuse evidence refreshed if its inputs change. **Join:** the repeated final roster builds. Charge shared hosted batch work to Q39-ii.

* [ ] **Q44 · Qualify bounded resident object reads**
  * `Q44-i` completes the native C-to-Gallina `ResidentReads.v` correspondence campaign joining `resident_reads.c`, `resident_scalar.c`, `storage_publish.c`, and `crypto_core.c` across both root kinds; `Q44-ii` retains the purecap target two-instance join, full machine holder inventory, and sweep/reuse refinement.
  * [Q44-iii](docs/implementation/completion-log.md#q44-iii-authenticate-typed-resident-reads-across-both-native-pio-volumes) binds native typed PIO admission and completion to the current authenticated checkpoint on both volumes.
  * [Q44-iv](docs/implementation/completion-log.md#q44-iv-keep-authenticated-resident-reads-across-one-native-update) checks a pinned predecessor through one user-data update and scalar retirement on both native volumes. The campaign stops at quarantine.
  * [Q44-v](docs/implementation/completion-log.md#q44-v-sweep-and-reuse-native-resident-buffers-across-paired-recovery) checks native private-buffer reuse and recovery of both volumes on one device and crypto core.
  * [Q44-vi](docs/implementation/completion-log.md#q44-vi-observe-the-resident-owner-on-standalone-purecap-sail) checks returned bytes and common stores for both root kinds on standalone purecap Sail.
  * [Q44-vii](docs/implementation/completion-log.md#q44-vii-check-paired-protected-reads-and-physical-reuse-on-purecap) checks two holders per domain, common writes and physical reuse on the focused scalar target.
  * [Q44-viii](docs/implementation/completion-log.md#q44-viii-authenticate-resident-successor-lookups-and-pinned-reads-on-purecap-sail) checks authenticated lookup, predecessor delivery and reuse on both standalone volumes.
  * [Q44-ix](docs/implementation/completion-log.md#q44-ix-open-authenticated-successor-extents-through-protected-calls-on-purecap) checks protected extent opening and refusal before publication on both standalone volumes.
  * [Q44-x](docs/implementation/completion-log.md#q44-x-read-both-durable-volumes-and-open-their-protected-roots-on-purecap) checks protected leaf and extent reads from durable media on both modeled volumes.
  * [Q44-xi](docs/implementation/completion-log.md#q44-xi-recover-mirrored-checkpoints-on-both-purecap-resident-volumes) checks checkpoint choice on both modeled volumes before opening and reading the selected roots.
  * [Q44-xii](docs/implementation/completion-log.md#q44-xii-compare-authenticated-resident-reads-through-physical-reuse) checks both read histories through quarantine and compares physical reuse with a delayed holder.
  * [ ] **Q44-ii · Complete purecap target resident-read and two-instance storage join** · 1.5 h, range 1.1–1.9 · I
    * The [purecap resident clients](components/storage/resident-reads.md#protected-calls-during-purecap-resident-completion) completed both domains through protected imports in the [single-image replay](tools/composer/README.md#single-image-scalar-replay). Neither read window wrote common owner state. The compiled reacquisition control wrote twice in the system window and four times in the user window despite returning the correct bytes. Native successor lookup, public test keys and the post-compilation import adaptation limit this evidence.
    * **Live protected-call checkpoint:** [Live protected storage and crypto-core join](components/storage/README.md#live-protected-storage-and-crypto-core-join) ran Q39 `qual-v2-1` compiled `crypto_core.c` and switcher calls on the shared focused Sail simulator across both `slot 0` and `slot 1` (8 cases: 2 passing at `162,352` retired instructions with `1,552` scrubbed granules zeroed; 6 wrong-slot/length+1/output-substitution refusals at HTIF `91` with `512` granules zeroed and no reply digest). [Live protected storage and crypto-core Sail join](docs/implementation/retained-evidence/m53d-q44-live-protected-join-20261225/manifest.json), SHA256 `59f5ededa3855fc1f6ec2f626a94392a4d17fc0db3e7bda295ad0b35926118e3`.
    * **Acceptance remains open.** Join the authenticated reader to the installed PIO service and target publication path. Check predecessor lifetime across arbitrary tree shapes and cover the installed writers and holders across kernel, saved contexts and devices. Establish verifier and barrier soundness, purecap correspondence, scheduled sweep and service reactivation with M5.3d-ii.
    * **Dispatch. Start:** landed `Q44-i` host C-to-Gallina correspondence, [ResidentReads.v](proofs/ResidentReads.v), and [the resident-object read contract](docs/implementation/contracts/resident-object-reads.md). **Join:** M5.3d-ii's executable purecap authentication, storage and two-instance target path; M5.4 consumes the same lifetime and identity interface rather than creating another cache or reader proof.

* [ ] **Q45 · Qualify the Rocq dependency refresh**
  * [Q45-i](docs/implementation/completion-log.md#q45-i-separate-the-quickchick-candidate-recipe-from-the-qualified-lock) accepts the pinned recipe and crossed-source refusals.
  * [ ] **Q45-ii · Qualify native dependency consumers and adopt the refreshed locks** · 2 h, range 1–3 · X
    * The [merged WasmCert changes](docs/implementation/upstream-prs.md#upstream-54) address the [Rocq 9.3 trial stop](tools/opam/certirocq-compatibility.md#native-trial-verdict). Reopening that trial requires a separate contract for the executable change to `normalise`, including transparency, semantic agreement and frozen consumer readings. Production oracle adoption remains deferred.
    * **Start:** Q45-i's pinned candidate, existing qualified snapshots and the [refresh contract](tools/opam/README.md#rocq-dependency-refresh). **Owns:** the hosted QuickChick export, isolated CertiRocq transitive candidate trial, Q39's contained compiler rebuild at the candidate lock, and coordinated Dune adoption in the proof-gate and Sail switches. **Check:** fresh hosted recipe build, properties, independent import, seeded comparison and polymorphic extraction. Require the contract's native CertiRocq consumer, exact-assumption, recursive-kernel and complete-vector checks. Recheck the Rocq replay-base export and Fiat-Crypto emission and vectors before changing the matching support-qualification and development-tool identities. Replace lock snapshots only with the actual qualified exports. **Join:** the existing production package bounds, source semantics, Host CI and every Guest CI lane on the settled revision. The estimate excludes unattended build runtime.

* [ ] **Q46 · Repair dictionary identity, executive clock arithmetic and apex transport**
  * These bounded corrections retain the permanent dictionary decision, the static executive and the full-system proof owners. Each child starts after its own contract is committed; local candidate delivery leaves hosted acceptance pending.
  * [ ] **Q46b · Refuse executive clock overflow before dispatch**
    * [Q46b-i](docs/implementation/completion-log.md#q46b-i-qualify-the-executive-clock-horizon-on-the-scalar-target) accepts the checked arithmetic, transactional cursor and refusal before dispatch on the bounded purecap target.
    * [ ] **Q46b-ii · Accept hosted executive clock validation** · 0.5 h, range 0–1 · I
      * **Start:** Q46b-i's qualified-compiler replay and the [executive-clock repair contract](docs/implementation/contracts/executive-clock-repair.md#acceptance). **Owns:** review of the existing hosted acceptance gates for the clock repair. **Check:** passing Host CI and the affected contained-compiler/Sail target campaign on their bound inputs. **Join:** Q39's compiler qualification and the selected target inputs. Replay any affected check after input drift.

**Evidence and cost stay with their owners.** Q2b owns the target connection
and Q3b the functional and fault evidence. Compiler, admission and image
validation owners retain the exact-artifact duties. Share matching source,
configuration, image and baseline records. Changed semantics or bytes
invalidate affected evidence. Use [Q2c's foundation map](docs/hardware/cheri-foundation-map.md#foundation-ownership-ledger)
across both projects. Charge each missing theorem, port, primitive or
executable once. Q20c remains canceled.

Select a candidate to address a specific failed predicate. The
[pinned HoldFast strategy](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/verification-strategy.md#existing-tooling-and-implementation-owners)
owns the proof-tool research map. [THIRD-PARTY.md](THIRD-PARTY.md) records
dependency decisions. Reuse readings for identical revisions and review
terms and transitive dependencies before incorporation. Model weights,
generated output and physical-design inputs retain their own provenance
requirements.

Q6's conventional-memory simulators are conditional on a topology comparison needing them, and Q19's automation on a demonstrated proof-client cost; what a qualified-source survey adds to Q19's candidate list is terms and not a cost, and the terms that decide whether a named candidate can be anything but a reading are stated at the child that reads it and recorded against its consumer by Q27c. **Q5's solver is conditional on both the enumeration's exposed need and Q27a's disposition**, which is the condition Q5's own cell carries and which Q27a settles by naming the solver shapes the register admits and those it refuses. A small decisive rejection ends an experiment before a new toolchain or subsystem is built. Mandatory obligations survive a rejected route and return to their named owners.

No assessment completion automatically increases a performance estimate. For an optimization affecting fraction `f` of runtime by factor `s`, the unchanged-cost bound is `1 / ((1 - f) + f / s)`; added transfers or changed scheduling require a fresh whole-workload comparison. Better packing is not more fabricated capacity, and host performance is not target throughput.

* [ ] **Q47 · Qualify library callbacks and runtime teardown**
  * `Q47-i` delivers `RuntimeBoundary.v` (callback-safety bounds, UTF-8/object-ID binding, reentrancy/ownership linearity, native abandonment, and multi-class holder retirement proofs) and the source-derived boundary inventory and adversarial/seeded-defect evaluator in `tools/vos/runtime_boundary.py`; `Q47-ii` retains linked purecap native closures, TAL/certifying-Rust joins, and target execution campaigns.
  * [ ] **Q47-ii · Qualify linked native purecap closures, TAL/certifying-Rust joins and target campaigns** · 14 h, range 10–18 · I · after the M8a gate
    * **Start:** landed `Q47-i` (`RuntimeBoundary.v`, `runtime_boundary.py`), the committed [runtime-boundary hardening contract](docs/implementation/contracts/runtime-boundary-hardening.md), read with the [FORGE disposition](docs/background/critique.md#rust-library-soundness-and-runtime-boundaries), the real package/linker closure and the existing native admission and lifecycle interfaces. Exact-artifact acceptance requires complete native producers.
    * **Owns:** the linked native purecap closure inventory, adversarial callback and teardown controls on target, seeded native defects, and the qualification joins across linked `core`/`alloc`/`std` fragments, capability libc, allocator/collection libraries, compiler helpers, generated wrappers, HAL calls, and guest imports.
    * **Check:** the contract's callback and abort/retirement predicates hold on every linked boundary through checked safety/lifecycle proofs and exact-native positive/negative controls. Changing object identity, dropping validation, admitting unwind glue or reusing backing before completion is detected by an executed mutant. Stillborn mutants, survivors, fixture-only evidence and missing native producers leave the affected acceptance open.
    * **Callback cases.** Use HoldFast's [effect laws](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/release_effects.v) to test the boundary inventory. Resolve aliases to actual linked callees. Preserve the caller's effect bound across a helper refactor. Reject a write followed by restoration under a read-only contract and a new callback outside the allowed set. Replay the native defects through the real wrappers.
    * **Allocator case.** Qualify one [pool-backed Rust scratch workload](docs/implementation/contracts/runtime-boundary-hardening.md#pool-backed-rust-scratch-allocation) against the default verified heap. Apply the [shared pool accounting](#pool-accounting-across-clients) to fallible growth, exhaustion without fallback and teardown. Measure peak charged backing and time to reuse on the exact purecap closures.
    * **Join:** R-18-018(b)'s TAL checker/soundness and certifying-Rust certificate mode, M7.1c's production admission, Q34c's heap refinement, M4.4/R2's actual retirement barrier, the HAL, supervisor and Q34f/Q34g's host/engine proofs. Existing owners retain foundational implementation/proof budgets; missing foundations are assigned and priced before implementation opens.
    * **Estimate basis:** linked closure/callback/teardown target controls and owner joins 10–18 h, conditional on accepted native producer interfaces and excluding foundational proofs and unattended hosted execution.

* [ ] **Q48 · Remove redundant state and work from the reference implementation**
  * Adopt each candidate on its own evidence. Use the same inputs and public boundaries for the baseline and candidate. Record an affected resource measure and keep existing release requirements and acceptance gates.
  * [ ] **Q48e · Limit intermediate proof-checker environments to dependency closures**
    * [Q48e-i](docs/implementation/completion-log.md#q48e-i-check-intermediate-proof-workers-with-their-transitive-imports) accepts the dependency-scoped workers and their focused correctness controls.
    * [ ] **Q48e-ii · Compare hosted proof-worker verdicts and resource use** · 2 h, range 1–3 · I
      * **Start:** Q48e-i's baseline and candidate scheduler with a matched proof roster, locked toolchain, runner and cache state. **Owns:** the [hosted equivalent-work comparison](tools/performance.md#parallel-kernel-execution). **Check:** compare complete retained roster, assumption and kernel verdicts and warm and changed-input decisions, with each receipt bound to its own gate and inputs. Record elapsed time and peak resident memory at the same scope for both schedulers. **Join:** passing full Guest CI proofs at the settled revision.
  * [ ] **Q48g · Compare direct wire-backed resident proof terms**
    * [Q48g-i](docs/implementation/completion-log.md#q48g-i-compare-three-term-readers-on-the-native-recursive-export) compares the cost and decisions of the materialized, indexed and sharing readers.
    * [ ] **Q48g-ii · Decide the resident representation on the qualified checkpoint** · 3 h, range 1.5–4.5 · X
      * Repeat the [byte-backed comparison](docs/assurance/cic-checker-qualification.md#byte-backed-term-comparison) with the complete environment, serializer proof and qualified judgment. Retain the parent checks below before changing the format.
    * **Start:** M6.2b-0a's actual serialized dependency closure and [the wire and arena contract](docs/assurance/cic-checker-qualification.md#bounded-wire-and-arena-contract). **Owns:** compare materialized terms with indexed byte-backed terms, including backward references where the binder context permits sharing. **Execute:** preserve canonical decoding and the same committed environment, judgment and resource bounds. **Check:** use actual exports and malformed neighbors, compare complete evidence size, arena and charged conversion work, and specify the serializer and checking correspondence before a format change. **Join:** M6.2b-0a/0b's qualification and M6.2b-ii's concrete refinement. Missing actual input leaves the representation decision open.
  * [ ] **Q48h · Evaluate the vector-only laptop compute roster** · 8 h, range 4–12 · X
    * **Start:** [the matrix margin and denominator](docs/hardware/isa-profile.md#3-custom-and-fork-and-frozen-instructions) and [the composed laptop workload](docs/spec.md#r-18-004b). **Owns:** compare the strongest admitted RVV dense-GEMM route with the matrix candidate and assess concurrent vector-only placement. **Execute:** apply R-15-116's admission decision only on matched sustained measurements and reconcile the release clause through the register before changing the roster. **Check:** same workloads, placement, frequency basis, timing, memory/revocation traffic and sustained release floors, with geometry and extension identities recorded. **Join:** M0.8c and the physical/process and workload qualification owners. Missing measurements leave the decision open.
    * **Pending input:** [the vector-only comparison](docs/implementation/contracts/matrix-margin.md#vector-only-release-comparison) uses M0.8c's real same-work GEMM report and the release workload's concurrent placement and bandwidth evidence. The margin-report checker passes five focused fixture cases and can consume the real report once the composed inference workload, matched kernels and calibrated receipts exist.

<a id="q49"></a>

* [ ] **Q49 · Qualify selected operating-system research on local boundaries**
  * Use the [research disposition](docs/background/critique.md#selected-operating-system-research), [scalar observation](docs/implementation/completion-log.md#q49a-observe-successful-capability-traffic-in-the-scalar-corpus) and [paired workload result](docs/implementation/completion-log.md#q49g-generate-and-check-paired-ordinary-fetch-capability-workloads) at the boundaries below. The estimates cover optional bounded local trials with their named source artifacts available. Missing producers and foundations return to their existing owners or require separate scope and estimates.
  * [ ] **Q49b · Compare reachable capability authority with the composition at stopped states**
    * [Q49b-i](docs/implementation/completion-log.md#q49b-i-reconstruct-visible-authority-and-effects-of-the-private-copy-calls) checks service-visible roots, stack authority and the effects of the retained calls.
    * [ ] **Q49b-ii · Qualify complete stopped captures against the installed composition** · 10 h, range 5–15 · X
      * Reuse the [call reader](docs/assurance/proof-reuse/hardware.md#authority-and-effects-of-the-private-copy-calls) for observed service effects. Require independent PCC, initial tags, revocation, saved-context and device holdings for the whole-machine comparison below.
      * Run [paired isolation probes](docs/assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes) on the same image and epochs as M7.1d. Match independent captures to each source mutation and replay the shortest excess path.
    * **Fixture checkpoint:** the [bounded reader](tools/vos/capability_reachability.py) checks root and RAM completeness, permission attenuation, cycles, revocation and surviving CPU, saved-context and device use. [Synthetic controls](tools/tests/test_capability_reachability.py) exercise competing paths and excess rights over unchanged byte ranges. The installed comparison still needs identities for individual slots.
    * **Start:** [the snapshot qualification](docs/assurance/proof-reuse/hardware.md#capability-reachability-from-a-development-snapshot). **Owns:** actual stopped development captures once the root, tag, effective-load and revocation producers exist. **Check:** compare observed permissions and paths with the composition and refuse handoff completion in the presence of surviving CPU, saved-context or device use. For a captured sealed endpoint, bind any claimed indirect effect to the named call and its concrete observation under the [switcher comparison](docs/assurance/proof-reuse/hardware.md#hw-20-griotte-callreturn-and-relational-compartment-reasoning). An unobserved effect stays open. **Join:** M7.1's exact composition, Q22a/M4.4's holder inventory and R2's [handoff controls](docs/assurance/proof-reuse/hardware.md#hardware-enforced-handoff-as-a-negative-control).
  * [Q49c's bounded block protocol and route comparison](docs/implementation/completion-log.md#q49c-compare-device-transitions-and-independent-address-routes) has landed. R1c-ii and R2 own the integrated device, map and transport.
  * [Q49d's actual-source concurrency campaign](docs/implementation/completion-log.md#q49d-exercise-real-shared-ring-c-against-bounded-concurrency-schedules) has landed. Q49e-ii consumes the diagnostics alongside executable machine and schedule evidence.
  * [ ] **Q49e · Qualify proof interfaces on selected copy and resident-read clients**
    * [ ] **Q49e-i · Check the framed copy-service publish link** · 14 h, range 8–20 · X
      * **Start** with M7.1e's exact C and assembly producers and Q35d's accepted machine-proof foundations. **Own** one [three-axis link](docs/assurance/proof-reuse/systems.md#sys-refinement-algebra-across-modules-abstraction-and-state). Use the [Q25bb serialized laws](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/copy_service_laws.v) to relate the acquired live window to queue membership, private staging to the original payload and refusal to unchanged outputs. Establish the relation to the actual slots and cursors before using the laws. Keep the frozen caller independent of interface design.
      * **Check** the same submission and refusal under equivalent state projections. Mutate the source after publication. Reject a duplicate live ID across wrap and permit reuse after consumption. Check the actual publish and signal call with distinct controls for the target, installed bytes and live-slot ownership. **Join** U-25's coverage and exact assumption audit. Q49e-ii owns multicore safety and progress across yields.
    * [ ] **Q49e-ii · Check copy-ring safety and scheduled progress across yields** · 18 h, range 9–27 · X
      * **Start:** the accepted copy-ring transitions, multicore machine correspondence and signed visits. **Owns:** one [guarded safety and scheduled progress join](docs/assurance/proof-reuse/systems.md#sys-guarded-refinement-and-scheduled-completion) with proof-only event identities. **Check:** live and delayed handoffs, coalescing, reset and loss-of-hint or lost-recheck controls. Bind publication and its terminal event to the executed machine code. Count each visit and charged service segment in the response bound. A control that removes the only timely visit must fail the service premise. **Join:** M7.1e, Q49d's diagnostics and the schedule owner. [Interactive timing comparison](docs/assurance/proof-reuse/systems.md#sys-interactive-timing-event-bounds-at-machine-code) · [Trace-to-schedule comparison](docs/assurance/proof-reuse/systems.md#sys-refinedprosa-a-response-time-bound-joined-to-the-c-scheduler-that-earns-it)
      * Charge the [interrupted copy and first fresh transfer](docs/implementation/contracts/supervisor-context.md#copy-service-recovery-across-publication) from M7.1b through the client's observation, including retirement and backoff. Check the peer's unchanged service separately.
    * [Q49e-iii](docs/implementation/completion-log.md#q49e-iii-check-callback-effects-and-completion-identity-in-resident-reads) checks callback identity across refusal, retry and delivery on the native adapter. Q44-ii owns target lifetime and writer evidence. Q47-ii owns linked-library callbacks.
  * [ ] **Q49f · Compare compiled pool geometry and bounded ready stock**
    * **Start:** [the matched allocator comparisons](docs/implementation/static-memory/literature.md#compiled-pool-geometry-and-prepared-slots) and the existing class, alignment and arena witnesses. **Owns:** compare exact immutable slot layouts under the same demand, then compare on-request zeroing with reserved-slot preparation holding the selected layout fixed. **Check:** reject illegal base/length, live or delayed holders, incomplete zeroing, unsupported bursts and over-budget preparation. Keep the standing candidate unless the documented demand, space or worst-case latency predicate passes with all charged resources and deadlines. **Join:** Q5b's actual placement data, Q22a and M4.4/R2's reuse evidence, Q34c's pool service, Q32's optional workflow inputs and M7.2's compiled target capture.
    * [Q49f-i](docs/implementation/completion-log.md#q49f-i-compare-immutable-pool-layouts-over-bounded-host-demands) accepts the bounded offline geometry comparator and matched demand fixtures without runtime authority or a product-gain claim.
    * [ ] **Q49f-ii · Compare prepared stock and qualify pool variants on the roster**
      * [Q49f-ii-a](docs/implementation/completion-log.md#q49f-ii-a-compare-bounded-prepared-stock-on-matched-host-pool-histories) accepts the bounded offline prepared-stock comparison on ordered host allocation histories; actual-roster qualification remains open.
      * [ ] **Q49f-ii-b · Qualify prepared stock and compiled geometry on the actual roster** · 8.5 h, range 4.7–12.3 · X
        * **Start** with Q49f-ii-a and the parent's actual workload, schedule and holder inputs. **Own** the remaining compiled geometry and preparation comparison. **Check** the parent's full target predicate using [separate payload, backing and reservation charges](#pool-accounting-across-clients) on matched histories. Include ready stock, metadata, preparation work, deadlines and all reuse controls. **Join** the actual roster and service dependencies, including M7.2's target capture.

<a id="production-security-qualification"></a>

* [ ] **Q50 · Qualify the production laptop security contract**
  * Production release, including an update or recovery image that can exercise production authority, depends on the following results. Keep M8a and Q10 useful as research milestones. A narrower experiment can earn its own result. It cannot authorize a production claim. The estimates below cover first bounded integrations with named inputs available. Existing owners keep their work and estimates. Full proofs, hardware construction, independent production measurements and field exercises below also have to land.
  * **Use the same operation across independent reviews.** At their respective entry points, Q50g exercises the actual holder-approved raster export under hostile demand, Q50i computes the expected pixels independently and checks the installed flow, and Q50b observes the grant history and coalition timing. Fix the input pair, destination, grants and workload once. Reuse matching observations while keeping the human study, leakage proof and hidden-field controls separate.
  * **Share the transaction and fault locations.** Q50e supplies the signed generation, acknowledged data set and cut points for Q50h's recovery drill. Q50h still exercises channel loss, a destroyed source and each missing domain. Q50f follows the [real session](docs/implementation/attested-tls-protocol.md#outstanding-joins) to its local effect. Q50j requires the separate pair protocol, both endpoints and remote commit. Reuse common storage or custody evidence only on identical inputs.
  * **Start layout replay at the block freeze.** Q50a supplies the independently reviewed candidate manifest and Q50d identifies the authorization, commit and reset boundary. Q50k can then check the routed block while matched specimens undergo qualification. Return the extracted connectivity and certificate to Q50d and Q50a before either final decision. A changed block, library, lot or configuration reopens every affected check.
  * [ ] **Q50a · Bind the release decision to one configuration**
    * [Q50a-i](docs/implementation/completion-log.md#q50a-i-check-evidence-reuse-across-quarantined-scalar-trials) checks transitive reuse and interrupted receipt publication on scalar fixtures. Production release stays disabled.
    * [ ] **Q50a-ii · Qualify the release decision and protected promotion** · 19 h, range 11–27 · I
      * **Start** with the trial reader and qualified evidence from the owners below. **Own** authenticated inputs, actual witness replay, independent review and power-safe promotion. **Check** the complete parent predicate against the production population.
    * **Start:** [production release rule](docs/spec.md#r-18-004f), Q10 and the existing proof inventory. **Owns:** the release manifest, its independent review, its evidence reader and a first wired decision, including quarantined offline trials, dependency-checked evidence reuse and power-safe promotion. **Check:** accept a witnessed nonempty closure at its actual tier and block the production verdict on a missing core/endpoint, a changed checker, an assumption outside the budget, a different die lot, or a workload result from another configuration. **Join:** the full software-to-RTL proof chain, independently replayed routed-layout certificates, the actual product workload and separately qualified physical specimens. Require useful operations and negative controls for every production security extension on the qualified configuration. **Execute:** build the reader on the scalar fixture first and require the entire production roster at release.
  * [ ] **Q50b · Exercise content-only release and compose cumulative leakage**
    * [Q50b-i](docs/implementation/completion-log.md#q50b-i-check-joint-disclosure-histories-for-a-bounded-export) checks joint lifetime and interval budgets against adaptive observers.
    * [ ] **Q50b-ii · Prove the installed release policy and qualify the roster**
      * [Q50b-ii-a](docs/implementation/completion-log.md#q50b-ii-a-prove-causal-replay-and-joint-prefix-budgets-for-bounded-raster-histories) proves replay and joint bounds for the modeled raster population.
      * [ ] **Q50b-ii-b · Qualify observation coverage, durable credit and installed service** · 20 h, range 10–30 · X
        * Reuse the [joint history trial](components/trusted-screen/README.md#joint-history-trial) where projections agree. Apply the complete parent predicate below, including the general causal and distributional proofs, every coalition, installed observations, durable credit and notification service.
    * The [fixed-cadence proof](docs/assurance/security-policy-model.md#8-arrival-timing-under-release) covers a live powerbox grant with a separate timing right. An adaptive observer with its own reserved probe cell cannot distinguish two arrivals within the same interval. A shared-cell control distinguishes them despite identical delivery. The installed service, durable credit and joint bound across the roster remain open.
    * **Start:** [release projections](docs/spec.md#r-05-156c), [joint observation budget](docs/spec.md#r-05-156d) and U-01. **Owns:** the strengthened policy model and its first checked application to a real grant and observer. **Check:** show a permitted payload transfer, independently scoped timing if explicitly granted, and equal protected timing, progress and fault histories where policy requires them. Exercise silence, correlation, adaptive requests, reset and repeated grants that pass each local alphabet check but exceed the joint bound. Qualify the [fixed-cadence notification](docs/spec.md#r-05-156e) at its burst and delivery deadline, with indistinguishable within-interval arrivals, empty ticks and independent queue probes as the observer policy requires. **Join:** R-08-022, scheduler, powerbox, devices and the unconditional apex. **Execute:** audit all release projections and coalitions in the final roster before accepting it.
  * [ ] **Q50c · Isolate desktop principals and require object safety for every Wasm execution** · 23 h, range 11.5–34.5 · X
    * **Reuse** the [detached object controls](docs/implementation/contracts/application-host.md#detached-object-evidence) for the pilot's start-time refusals. The Core-valid field and allocation crossings, rehashed instruction change and independent binding and permission cases replace the first bulk-copy fixture design and construction. Adapt [Almide and Iris-RichWasm](docs/assurance/proof-reuse/parsers.md#guest-object-evidence) for coverage and import ownership. The estimate retains the real modules, proof check, principal isolation and live adapter join.
    * **Prepare** the [principal isolation](docs/spec.md#r-14-011d) and [guest object safety](docs/spec.md#r-14-013i) interfaces alongside Q34f/g/h. Fix the exact module, imports, object and subobject layout, initialization, ownership and lifetime inputs with the producer and host. Scope and price missing proof production, checker soundness and correspondence as soon as the real module and adapter are known.
    * **Start** checker work on the reviewed Q34e–i contracts and actual module and adapter inputs under the applicable implementation gates. Return the object judgment to Q34f/h before any production execution, including start, preinitialization and restore. **Own** the two-principal pilot on Q34e–i's real outputs. **Check** by running a locally edited Core guest and an unchanged external module with detached evidence. Include a private document in the full campaign. Refuse missing evidence on public input, intra-arena overflow, stale and uninitialized accesses, an aliased service queue and a restore with the wrong binding. **Join:** complete all local, fetched, embedded and restored guest routes and the eight-principal production workload. Check coalitions' joint observations under load, private input, churn and reuse, and include proof verification, queue reservations, peak memory and latency. **Execute:** price universal proof production, checker soundness and executable correspondence, isolated resource accounting and full-roster integration beyond the two-principal pilot.
  * [ ] **Q50d · Connect the fault and power-loss evidence to release**
    * [Q50d-i](docs/implementation/completion-log.md#q50d-i-check-protected-copy-placement-against-the-physical-memory-map) checks protected placement, copy reachability and a single authorized scan against the scalar map.
    * [ ] **Q50d-ii · Qualify the physical copy paths and fault-protected commit** · 30 h, range 15–45 · X
      * Apply the complete parent predicate to the actual inventory, all workload paths, pairs of events, measurements and release decision.
    * **Start:** [power-loss rule](docs/spec.md#r-15-200a), [powered placement](docs/spec.md#r-15-200b), [commit rule](docs/spec.md#r-16-008h), [combined exposure](docs/spec.md#r-17-058j), R5/R5a and Q41. **Owns:** qualification decisions for one complete secret-copy path and one authorization through the final commit. **Check:** put private pixels in refreshed bulk or an unintended scan queue, omit a saved copy, and alter cut order. Exercise two adaptive events in one commit, including a shared dependency and a second event at restart. Include observable trips even when each isolated event looks safe. Each unsafe outcome invalidates the claim. Show the valid protected operation with private media, document and authorized display at the workload deadline. **Join:** the independently extracted layout, all covered paths and pairwise event sequences, cumulative joint probe/fault proof and measurements at declared production corners, with uncertainty, lot selection and requalification. **Execute:** keep engineering specifications, bounded model proofs and measured specimens identifiable.
  * [ ] **Q50e · Qualify custody, release identity and data recovery together**
    * [Q50e-i](docs/implementation/completion-log.md#q50e-i-decide-inherited-asset-access-over-finite-policy-transitions) checks shared-key exposure and migration against the preceding asset policy.
    * [Q50e-ii](docs/implementation/completion-log.md#q50e-ii-check-disaster-acknowledgement-against-shared-loss-domains) checks current-head support, surviving custody and safe retirement across declared losses.
    * [ ] **Q50e-iii · Qualify the production custody and recovery transaction** · 21 h, range 10.5–31.5 · X
      * Retain the entire parent predicate including real signers, verified evidence for all reachable behaviors, authenticated state, rollback resistance, physical custody and power-safe installation.
    * **Start:** [generation authorization](docs/spec.md#r-09-036a), [witness policy](docs/spec.md#r-13-023c), [cryptographic usage and entropy limits](docs/spec.md#r-09-006c), [durable acknowledgements](docs/spec.md#r-10-013j), Q22b/Q22f and Q42. **Owns:** a first boot/update/recovery transaction crossing the real signers, witness state and durable store, including production ROM parsing and verification of independent endorsements on both firmware stages and their boot-time cost. **Check:** exercise the declared compromise and unavailability bounds in each signer role and transitions under the old and successor policies. One signer alone cannot authorize protected changes. Exercise post-erase bootstrap, offline holder authorization, rotation, conflicting same-identity publications, power loss at each commit, key or entropy limit exhaustion and a stale yet authenticated restore. Verify the declared acknowledgement/loss boundary and absence of resurrected authority. **Join:** all custody roles, cryptoperiods, durable classes, backup routes and product evidence. Qualify [inherited data and key policy](docs/spec.md#r-11-005c) across multi-step updates, shared keys, recovery images and replacement devices. Exercise the same named interface with a widened destination, independently authorized migration, and rollback after narrowing on the final image. **Execute:** preserve the holder's private roster and distinguish deliberate historical import from normal recovery. Qualify [disaster-survivable saves](docs/spec.md#r-10-038a) with independently durable data, holder custody and rollback-resistant head evidence. Include shared-domain loss, stale quorum views, interrupted rotation and withheld acknowledgements.
  * [ ] **Q50f · Prove one session through its local effect**
    * [Q50f-i](docs/implementation/completion-log.md#q50f-i-check-appraisal-through-one-local-publication) proves single publication in the custody model and exercises the native destination checks.
    * [ ] **Q50f-ii · Bind the authenticated target transcript to the installed effect** · 22 h, range 11–33 · X
      * Join the [local delivery checkpoint](docs/implementation/attested-tls-protocol.md#local-delivery-checkpoint) to the actual wire protocol, key schedule and installed C path. Retain the full parent checks including executable correspondence, erasure, durable replay protection and compromise bounds.
    * **Start:** [session rule](docs/spec.md#r-12-032), Q22c, U-20 and M6.9. **Owns:** first protected operation bound to a live target session from authenticated transcript through local authorization and delivery. **Check:** good delivery, concurrent substitution, replay, compromise and teardown with a delayed response. **Join:** per-route protocol proof, executable refinement, concrete crypto bounds and R-17-016b's peer limits. **Execute:** repeat at each enabled endpoint. For the mandatory pre-enrolled pair Q50j also proves the remote data effect and the transcript at both devices. Q29 owns [browser lifecycle confinement](docs/spec.md#r-14-008k) when the browser ships, including crash, redirect, worker and storage reuse on the admitted engine. Its pilot alone cannot discharge this gate.
  * [ ] **Q50g · Qualify consent under hostile demand**
    * [Q50g-i](docs/implementation/completion-log.md#q50g-i-check-the-bounded-consent-request-queue) implements and checks the bounded pre-render consent queue on the host.
    * [ ] **Q50g-ii · Qualify the installed consent and protected export path**
      * [Q50g-ii-a](docs/implementation/completion-log.md#q50g-ii-a-exercise-a-single-use-raster-handoff-from-the-consent-queue) binds a frozen preview and one local transfer to the selected queue request.
      * [ ] **Q50g-ii-b · Qualify installed consent, trusted review and the protected transfer** · 18 h, range 8–28 · X
        * Retain the complete parent predicate below. Join the trial to the real trusted service, durable cancellation and recovery boundary, and authenticated endpoint.
        * The [bounded caller](components/trusted-screen/README.md#confirmation-after-presentation) checks [presentation and fresh input](docs/spec.md#r-12-081e) between selection and confirmation with synthetic events. Repeat the [VioletOS stalled-frame case](https://github.com/Immortal-Protocols/VioletOS/blob/9dd12980b26fe04e2988a78fe897cfa14e92ebfc/system/compositor/tests/server.rs#L5125-L5153) and both sides of each quiet, dwell and expiry boundary on the actual panel and input path. Require zero output on premature or stale input, replacement and interruption, then one delivery on a fresh valid review. Qualify every supported access mode.
      * **Start:** the bounded queue, [holder-initiated review](docs/spec.md#r-12-081b) and [protected export](docs/spec.md#r-12-081c). **Owns:** the queue's installed authenticated ingress and reserved holder service, and one admitted export path with a qualification trace of its actual local effect. **Check:** under maximum hostile fan-in no unsolicited trusted prompt opens, holder revocation remains available within its bound, and duplicate, replaced, restarted or ambiguous remote deliveries cannot authorize a second handoff. **Join:** qualify the [canonical raster export](docs/spec.md#r-12-081d) on real display/input, with independent decode equality, paired files containing different hidden fields, no original-file fallback, and preregistered error and task-completion limits by supported population. **Execute:** inspect the current grant set, retain private test data only for the qualification study, and preserve the absence of a historical consent log on the shipped device.
  * [ ] **Q50h · Drill containment, minimum service and checked repair**
    * [Q50h-i](docs/implementation/completion-log.md#q50h-i-restore-a-current-encrypted-save-on-a-clean-replacement-in-the-host-harness) checks clean-device recovery of the latest edit after each external replica loss.
    * [ ] **Q50h-ii · Qualify minimum service, incident response and replacement recovery** · 25 h, range 12.5–37.5 · X
      * Retain the complete parent predicate, including actual covered failures, power loss, delivery, activation, qualified custody, recovery time and support commitments.
    * **Start:** [incident and minimum-service contract](docs/spec.md#r-16-010a), signed recovery media, independent discovery source and a candidate with reserved resources. **Owns:** one incident drill from initial report through activation, with bounded minimum service demonstrated on the affected laptop. **Check:** meet predeclared resource and on-device time limits under primary-channel loss, freeze of an authentic checkpoint, full ordinary storage, interrupted recovery, repeated containment and cold verification. Distinguish unknown update currentness, fix-production targets and environmental downtime. **Join:** sentinel, updater, offline custody, trusted UI and the production support owner. **Execute:** repeat on every relevant configuration change and over the supported service life. Drill [disaster recovery](docs/spec.md#r-10-038a) on a clean replacement with the source destroyed and each other domain absent in turn. Verify every acknowledged transaction, the measured recovery bound and the new authority-free data lineage.

  * [ ] **Q50i · Bind a component flow proof to a protected export**
    * [Q50i-i](docs/implementation/completion-log.md#q50i-i-check-the-independent-raster-projection-and-native-encoder) checks native projection and canonical output against an independent decoder.
    * [ ] **Q50i-ii · Prove source flow and refine the installed export**
      * [Q50i-ii-a](docs/implementation/completion-log.md#q50i-ii-a-prove-the-bounded-raster-projection-and-one-shot-release-model) proves projection and grant properties and compares the model with the native adapter.
      * [ ] **Q50i-ii-b · Prove the source simulation and qualify every installed export exit** · 18 h, range 9–27 · X
        * Reuse the [raster flow evidence](components/trusted-screen/README.md#raster-flow-evidence) and establish the C elaboration, pointer and control-flow correspondence. Retain the complete parent predicate including the source law fit, relational value proof, display, disclosure history and installed endpoint.
    * **Start** with the [flow summary](docs/spec.md#r-05-156f), [approved raster](docs/spec.md#r-12-081d), U-01 and U-25. **Own** an independent reference projection and one bounded encoder-to-endpoint contract. Use the same approved pixels, recipient and grants as Q50g. Compare against the existing Gallina route on identical cases.
    * **Execute** the source proof in two parts. Instantiate HoldFast's [read, write and call footprints](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/release_effects.v) over the encoder, helpers and adapters. Resolve aliases to actual capabilities, principals and epochs. Separately instantiate the [relational flow proof](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/relational_ifc.v) for equal approved projections. Prove the release is authorized by the actual grant. Supply any missing proof on the existing route.
    * **Check** that different hidden metadata with identical approved pixels produces identical bytes, that decoding recovers those pixels and that failure sends no original file. Keep the declared call set fixed while adding a hidden bit, a secret branch or a rebound recipient. Each must fail its own check.
    * **Join** the trusted display, Q50b's observation history, Q50g's consent evidence and the linked binary on every exit. Use the [adoption decision](#holdfast-adoption-decision) before choosing HoldFast for the implementation. A HoldFast artifact needs the Q25am–Q25ar machine, source, compiler and admission evidence. Record which source proofs transfer and what remains at the target.
  * [ ] **Q50j · Qualify a pre-enrolled transfer and remote commit**
    * [Q50j-i](docs/implementation/completion-log.md#q50j-i-check-paired-inbox-publication-and-recovery-on-two-host-endpoints) exercises independent grants, reservation, remote publication and reconciliation under loss.
    * [Q50j-ii](docs/implementation/completion-log.md#q50j-ii-prove-equal-observations-for-the-ideal-paired-inbox-window) proves equality of observable histories for the bounded ideal channel.
    * [ ] **Q50j-iii · Qualify the provisioned pair and both installed commit paths** · 24 h, range 12–36 · X
      * Join the [paired inbox](docs/implementation/contracts/paired-inbox.md) to real provisioning and sealed storage, prove session and transcript correspondence with composable error bounds, and exercise recovery on both admitted images. Each part retains 4–12 h. Apply the full parent predicate including backups and physical assumptions.
    * **Start:** [pair key supply](docs/spec.md#r-09-006d), [paired remote effect](docs/spec.md#r-12-032b), Q50e/Q50f. **Owns:** one bounded two-device document inbox transfer with independent private one-use material, separately keyed authentication, public frame schedule and crash-safe consumption. **Check:** prove equality of full observable transcript distributions for equal authorized disclosures under ideal keys, bound the actual key and authentication errors, include visible receipts and backups, demonstrate useful remote commit, cut power at reservation and publication, lose a receipt, exhaust one side and forbid silent downgrade. A repeated submission or late receipt cannot repeat an effect. **Join:** both admitted images, real provisioning/storage boundary, full composable secrecy and forgery proofs, residual physical assumptions, and one-use material consumed or exhausted on either device.
  * [ ] **Q50k · Replay routed-layout equivalence for one security decision** · 32 h, range 16–48 · X
    * **Reuse** the [SEC-ic3-sim and Certifaiger witness interface](docs/assurance/proof-reuse/hardware.md#sequential-equivalence-witnesses) on the selected commit. The [LRAT comparison](docs/implementation/upstream-prs.md#upstream-59) determines which proof inputs need separate capture. Replay initial states, transition closure and output agreement independently. Reject an unsupported reset or omitted constraint before comparison. Changing the recipient must defeat the witness. Extraction, cell correspondence and kernel checking remain local obligations.
    * **Start:** [digital equivalence at tapeout](docs/spec.md#r-18-013a), Q50a's reviewed manifest, Q50d's selected commit and reset boundary, and a frozen library and routed block. **Owns:** first independently extracted digital netlist and replayable certificate for a stateful authority commit across RTL, synthesized gates and routed layout. **Check:** accept the correct block, detect a changed recipient or reset behavior and refuse an unmodeled cell or mismatched extraction. **Join:** all reachable production logic, characterized cells and physical assumptions, layout identity and separate fabrication qualification. Price full-chip extraction and proof engineering against the selected flow before dispatch.

**Q subtotal:** 3,102.8 h · 64% · 633 h complete · open range 1,388.1–3,551.5 h.

### M0 · Hardware reference

The curated Sail model supplies the scalar reference emulator. Its [profile-freeze contract](docs/implementation/contracts/freeze-measurement.md) and [differential corpus and trace schema](docs/assurance/differential-corpus.md) govern downstream comparisons.

* [ ] **M0.8 · Parameterize by core class**
  * The remaining datapath work is the M-class decision below. Its selected configuration uses the shared Sail model under R-15-005, and any instruction surface depends on the measured margin.

  * [ ] **M0.8c · M-class matrix extension and its scratchpad** · 5 h, range 3–7 · X · after the M8a gate
    * **Execute:** reuse the implemented scratchpad. Prepare the measurement and denominator contract before selecting an encoding; instantiate instructions only after margin/profile admission. A failed margin takes the deletion arm.
    * **Dispatch. Start:** the scratchpad and [matrix measurement contract](docs/implementation/contracts/matrix-margin.md). **Owns:** campaign plan/report checker before either instruction branch. **Check:** ratio, binding, completeness and refusal controls, then the host gate. **Join:** accepted backend, composed inference workload, sustained target-time/energy evidence and attended strongest-RVV review; fixtures close no instruction obligation.
    * **Instrument:** `run.py matrix-margin PLAN REPORT --json` checks plan/report bindings, complete cases, output identities and exact throughput/per-watt ratios; `run.py test --only matrix_margin` exercises boundaries/refusals. Real campaign/producer receipts remain owed. The checker authenticates no measurement and admits no surface.
    * **Remaining scope and price:** reuse the [landed scratchpad](docs/implementation/completion-log.md#m08c-scratchpad-implementation). Instruction admission follows M8a and gates no milestone. If IME ratifies, the cell covers version pinning and review. The profile currently names a unit without mnemonics, operands or encoding (R-15-007j). R-15-001a requires register/profile admission before model work. R-15-118's coprocessor line and R-08-003's element checks arrive with that surface.
    * **Admission and opcode ledger:** R-15-116 previously retained dense int8/bf16 matrix work at 8-10x, but R-15-116a now requires the strongest admitted M-class RVV denominator, including R-15-067l's dot products if ratified, with its extension set recorded. Batched dots collect the reduction tree and produce eight outputs; the stronger denominator can reverse admission. Passing retains a pin/authored encoding under R-15-014a second-act (ix), admitting surface, operand sourcing and encoding together; failing deletes the instruction half, R-15-117's software duty and R-15-009's re-pin, leaving matrix `vmclear` empty by construction. Measure before that act under [§1](#1-the-processor-the-fusion-soc-sail)'s value function. M0.6g forbids provisional measurement-conditioned rows. M0.6g/h's three/four rows still share custom-0 (`0b0001011`): `cclear` `funct3` 000, `vmclear` 001, indexed widths 011/111; 010/100/101/110 and all custom-1/custom-3 remain free (R-15-014a, R-15-067e).
    * **Re-pin comparison:** R-15-009's attached AME (`Ztt`), integrated IME (`Zvvm`) and vector-coupled VME (`Zvt`) retain [recorded revisions](docs/hardware/isa-profile.md#3-custom-and-fork-and-frozen-instructions) and [state/switch comparisons](docs/background/architectural-alternatives.md#x86-acearm-sme-architectural-state-not-imported). After the denominator measurement, re-read plans/revisions and compare registers/CSRs, full zeroization, memory/restart, M-class VLEN/systolic geometry, arithmetic/rounding/scaling and independent oracle coverage. Family names or vector-file reuse select nothing; oracle coverage adds no separate admission criterion.
    * Ten findings:
      * [The profile](docs/hardware/isa-profile.md) [§3](docs/hardware/isa-profile.md#3-custom-and-fork-and-frozen-instructions) books no matrix instruction. No tile file, no block-scale register (R-15-117) and exploratory outer-product sourcing decide no mnemonic, operand encoding or opcode; operands may still come from vector registers/memory.
      * No Sail instruction exists; `core_class.sail` holds geometry only. R-15-014b requires a booked unit to name its surface-admission act or raise a finding. R-15-116 puts this surface in measured second-act (ix), outside the current authoring scope.
      * R-15-167's scratchpad is placement, with no fill/eviction/valid array/tag array or lookup beyond address decode. Ownership is its new fact; R-15-165 fixes contents by explicit placement, not history.
      * R-15-168's local tier is outside R-15-247's two main-memory media. M0.14's class invariant exempts scratchpads; a third `MemoryClass` would misstate the count/K-60 and leave `memory_class_at` without a latency constant.
      * Matrix `vmclear` has no unit state: no tile file, software dequantization and R-15-118's coprocessor line leave only scratchpad contents. M0.6h's two missing members resolve by implementing one and proving the other empty.
      * No shipped composition declares a scratchpad range/size; R-15-108's DSE has not run and class `frozen` flags remain false. Carry/refuse the shape without installing placeholder addresses.
      * M0.10's C-class emulator cannot reach V/M scratchpads (R-15-165), so no corpus member is added. Three `$[test]` cases install a region above configured regions and restore the address map.
      * `memory.regions` is a list: new member properties leave configuration keys at 270. Schema conformance, including refusal of missing properties in either declaration, detects the change.
      * A second checkout sharing CMake's build tree fails at configure's source-cache check. [env.py](tools/vos/env.py)'s `VOS_BUILD_DIR`/`VOS_LOG_DIR` permit isolated lanes without a tool change; model lanes must not share that tree.
      * No checker rule is owed: class `scratchpad_bytes` and declared range share one configuration, checked by Sail validation on every consuming loop. A document checker would duplicate that reader.

**M0 subtotal:** 121.1 h · 2% · 116.1 h complete · open range 3–7 h.

<a id="m1-toolchain-spine-incl-the-cheri-compcert-prerequisite"></a>

### M1 · Toolchain spine (incl. the CHERI-CompCert prerequisite)

Build the *functional* CHERI-RISC-V CompCert backend as the first **target-execution prerequisite** (no purecap CertiCoq GC is needed, the on-device path is GC-free, [§0](#0-the-discipline-two-languages-two-golden-models)). The host-side **CertiCoq → Wasm** oracle and component authoring proceed independently; the **GC-free on-device lowering** (CompCert-C/VST through CHERI-CompCert; arena extraction via MetaCoq→Rust onto the Rust→CHERI compiler for allocation-light components) joins the backend to produce runnable purecap artifacts from a trivial Gallina program on the M0 emulator.
Ship the frozen-dialect **assembler, linker, and image composer** ([§0](#0-the-discipline-two-languages-two-golden-models)) in the same milestone; nothing downstream links without them. The bring-up realization of that sentence is M1.4′, the in-tree trio M0.12 already proved on the corpus, with M1.4 re-homing LLVM's disassembly and object tooling behind the gate; another assembler or composer needs a reviewed replacement contract.
M1.8a delivered the profile-freeze analyzer. After M8a, M1.8b connects the backend provenance outputs and runs the [ordered measurement campaign](docs/implementation/contracts/freeze-measurement.md#1-the-measured-act-what-is-decided-and-in-what-order). The campaign records the struck stack-save candidate with `n/a` byte and cycle columns. M8a compiles against the complete provisional profile under R-15-014a.
Later device-native artifacts use purecap and follow the [GC-free lowering contract](#0-the-discipline-two-languages-two-golden-models).

* [ ] **M1.3 · Add baseline target support and bound-directed lowering** · 12 h, range 8–16 · X · after the M8a gate
  * For a Q8 or Q4b locality candidate, apply the [schedule legality checks](docs/performance/intermediate-placement.md#choosing-a-legal-schedule) after register allocation. Reconcile live ranges, actual spills and sink-before-yield code with the memory plan and slot bound. Preserve the checked unfused lowering whenever the transform fails.
  * **Constant floor division:** [The reviewed reference contract](docs/implementation/contracts/constant-floor-division.md) admits Joffe's constant-divisor planner, evaluator and RV64 arithmetic-fragment tooling, with exact host-oracle qualification. Compiler adoption remains this item's work: select an actual floor-division caller, preserve its checked word semantics and compare complete linked cost under the contract's adoption predicate. The reference changes no C or ISA division semantics and supplies no measured target saving.
  * **Bit-count and service-vectorization qualification:** [The bounded follow-up](docs/assurance/vector-bitcount.md#compiler-and-service-follow-up) fixes native bit-count lowering cases and an ordinary-byte copy-service candidate under this item's existing duties. It retains the scalar-only kernel, capability-tag effects and final-artifact/WCET acceptance; Linux autovectorization percentages supply no target evidence.
  * **Equational pass automation:** [Pyrosome's verified e-graphs](docs/assurance/proof-reuse/languages.md#pyrosome-verified-e-graphs-reflective-equality-saturation-for-modular-compiler-proofs) supply a Rocq-native, solver-free reference for build-time local rewrite/lowering proofs (and the unpriced R-18-014/R-18-015 lowering work): reflective equality saturation for non-orientable rules, per-source-rule modular obligations with explicit value/effect guards (preserving soundness as capability traps, revocation or MMIO effects enter an IR), and cost-annotated minimal-residual extraction on saturation failure ([proof-assistance handoff](docs/assurance/proof-assistance.md#research-handoff-for-future-proof-producers)). This reference removes no priced work from M1.3, adds no on-device checker or axiom (R-05-163, R-05-164), and requires a locked-prover build and native transitive assumption audit before any library import.
  * **Float-memory residue:** F-319 remains here: VL=1 lowering must supply the float loads, stores and spills that the accepted M1.2b backend refuses. That implementation and target evidence are still owed.
  * **Execute:** Select a transform demanded by an actual target trace and qualify existing pass machinery first. Separate independent passes after their input/output contract lands, then compose them in a fixed order and recheck affected semantics and resource bounds. Unmeasured optimizations do not delay bring-up. Build the contained compiler in the contained build's locked switch, which Q39 establishes.
  * R-05-066 permits applicable CompCert-CT lowering examples and CryptOpt search methods as untrusted producer references. Keep candidates on the ordinary C/IR/backend path and require the existing final functional, source-correspondence, CT, masking and resource evidence. Retain a change only for measured useful output or reduced proof/rejection cost; the comparison adds no assembly checker, unchecked leaf or compiler-pedigree admission route.
  * **Delivery deferred**, because a golden model needs none of it: latency-aware scheduling, RVV autovectorization and SLP, `Zicond` if-conversion and fusion-pair adjacency are optimizations over a reference artifact [§0](#0-the-discipline-two-languages-two-golden-models) builds precisely because it comes first. Nothing on the M8a chain links against an optimized lowering. Spare-capacity work still needs the correct functional backend and each transform's reviewed predicate; it does not share ownership of the backend repair files.
  * **Production qualification.** Bind optimized output to renewed compiler, admission and image-validation evidence. Compare the [Chamois passes](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/assurance/verification-strategy.md#research-that-changes-the-experiments) before writing an equivalent transform. Check the chosen artifact's licence and preservation premises, including capability provenance. Price any port here before widening the work. Require measured target gains and checked preservation before crediting the transform.
* [ ] **M1.3a · Land outlining and tail merging in the backend** · 14 h, range 9–19 · I · after the M8a gate
  * **Execute:** Start on M1.2f's accepted backend, beside M1.3's other passes, and build the contained compiler in the contained build's locked switch, which Q39 establishes. Share the provenance schema and use one owner for pass ordering. Check legal frameless intra-compartment candidates first, then compare bytes and worst-case cycles on the required outlined corpus.
  * **Deferred with M1.8b**, whose sweep it gates and which is deferred with the freeze itself: R-15-014a settles the circularity by making the provisional profile a total compilation target, so nothing before the gate is compiled against an outlined corpus.
  * The [§13](docs/spec.md#13-packaging--supply-chain) duplication transforms R-15-036o assigns to this backend, which R-18-003c requires landed before the final freeze. It sits here rather than at its number because its two ends fix it: it consumes M1.2f's accepted functional backend, and M1.8b consumes its outlined corpus. M1.3's other optimizations can proceed beside it after the shared pass and provenance interfaces are reviewed.
  * R-15-036o's two scope rules are the deliverable's shape rather than a constraint on it: the transforms are **intra-compartment**, and only regions needing no frame of their own are candidates. A region that would take a frame is not a cheaper encoding of the same code, and a transform crossing a compartment would move code across the boundary the whole authority model is stated at.
  * The pass emits the **S4 provenance stratum** the analyzer consumes, region class by region class, because the measurement is a bytes-and-worst-case-cycles pair per admitted class rather than one figure: a transform that buys bytes and costs the worst case is a finding rather than a saving, and only the sidecar makes the pair computable.
  * R-15-036p orders this measurement **first** among the freeze's decisions, so the item gates FD-3 and through it the ordered act; M1.8b's sweep cannot start against an un-outlined corpus without measuring a machine the freeze will not admit.
* [ ] **M1.4 · Re-home LLVM disassembly and object tooling** · 8 h, range 5–11 · X · after the M8a gate
  * **Execute:** Name the missing disassembly/object-tooling consumer before porting LLVM pieces. Reuse M1.4′'s generated encoding and image composition; another assembler or composer needs a reviewed replacement contract. Keep any verified assembly/linking research in the separately scoped hardening program.
  * Exclude general dynamic linking.
  * **Re-priced and deferred behind M1.4′**, because once `dialect.py` is generated from the model bundle (S15) this item's residue is disassembly and object tooling rather than an encoder, and under M1.1a's containment the toolchain is undistributable anyway, so the reproducible-bootstrap ground for taking it early is not available to be spent.
  * **The upstream is pinned and its terms are read, so this item starts against a named edition rather than against whatever is current.** `upstream/llvm-project` is a gitlink at `c9f6051f`, a development commit on `main`, and [THIRD-PARTY.md](THIRD-PARTY.md) carries the row. `LICENSE.TXT` at that pin is **Apache-2.0 with LLVM-exception**: permissive, no copyleft term, no non-commercial restriction, and so the only licence on the three that gate this plan's toolchain which constrains neither the arm taken nor the arm left open. The exception waives the notice conditions of Apache §4(a), (b) and (d) for portions embedded in object form by compilation, which is the clause a compiler's own runtime pieces raise rather than one this item spends. The gitlink is unpopulated on purpose, this item not having started; a clone that needs it runs `git submodule update --init upstream/llvm-project`.
  * The branch used for dependency updates is explicit in [.gitmodules](.gitmodules), while the gitlink records the resolved commit. A clone uses that commit; a later dependency update fetches the branch again and reviews the resulting change.
  * [U-26](#u-26) owns the pre-M8a admission validation instrument. M1.4 owns the deferred disassembly and object-tooling work.

<a id="u-26"></a>

* [ ] **U-26 · Decide the validation instrument and state one record**
  * [U-26-i](docs/implementation/completion-log.md#u-26-i-compare-validation-sources-and-specify-the-record-interface) supplies the [proposed record and byte control](docs/assurance/encoding-validation.md#local-checks-and-first-instance) for Q2c's artifact-admission work under R-05-023, R-05-023a, R-05-023b and R-07-050. The instrument decision still requires the checked instance.
  * [ ] **U-26-ii · Check the encoding record and decide the instrument** · 11.5 h, range 6.5–16.5 · X
    * **Reuse** the [site reader](tools/vos/encoding_sites.py#inspect_text) and [rehashing control](tools/tests/test_q35d.py) for host fixture preparation. Carry both the original and changed packages into the kernel trial. Rebind to the canonical decoder and prove the tagged destination loses its tag. Only preparation of the byte control leaves the estimate.
    * **Start** with U-26-i, Q35b's accepted canonical term (U-21) and the checked R-13-016 agreement and R-13-017 rule for the instance. **Own** the instrument decision, Gallina record type and one hand-constructed instance. **Execute** against the [first unary rule](docs/assurance/machine-logic-breakdown.md#4-per-theory-work-and-the-first-checkable-increments) for `addi` if the actual encoding and required premises match. **Check** that the instance lifts the pinned term's decode, a changed byte fails and the locked kernel checks the instance with exactly the declared transitive assumptions.
    * **Join.** The artifact-admission workstream uses this decision to scope and price the production decompiler and per-artifact records in the [admission handoff](#production-admission-foundations). The R-07-050 fast-path proof can use the record shape under its own implementation scope.
* [ ] **M1.8 · Build and wire the profile-freeze analyzer**
  * Split at entry, along the seam [§4](docs/implementation/contracts/freeze-measurement.md#4-the-emitter-provenance-schema) already cuts. M1.8a is the instrument, and it needs nothing built: [the measurement contract](docs/implementation/contracts/freeze-measurement.md) fixes every enumeration, [§4](docs/implementation/contracts/freeze-measurement.md#4-the-emitter-provenance-schema) fixes the record's fields, and [§8](docs/implementation/contracts/freeze-measurement.md#8-declared-parameters) fixes every declared value, so the analyzer is written against a specification rather than against an output. M1.8b is the three inputs that join into its one table and the sweep over them, and its final sweep consumes M1.2f's accepted backend, M1.3a's outlined corpus and M1.4′'s landed composer outputs. Re-priced at the split against what the first half measured.

  * [ ] **M1.8b · The emitters, the sweep, and the published report** · 9.5 h, range 6–13 · I · Parallel, behind M1.4′ · after the M8a gate
    * **Execute:** Consume the amended contract and implement sidecar and analyzer-fixture packages independently, reusing the landed composer inputs. Cache immutable corpus inputs; execute each ordered variant with its own required S6 reselection, and publish only after the real-input sweep.
    * M8a uses the complete provisional profile under R-15-014a. The final sweep uses M1.4′'s link map and per-site table and M1.3a's outlined corpus to decide the code-size rows.
    * **Dispatch. Start:** the amended contract below, whose authoring needed no M8a image, and the contained build's locked switch, which Q39 establishes and in which its backend changes build the contained compiler. **Owns:** separate producer-side packages for the backend sidecar and composer inputs, plus an analyzer-harness owner, over the declared schemas below. Coordinate backend changes with M1.2's owner rather than editing its emission sites concurrently. **Check:** schema refusals and fixture-driven analyzer checks establish plumbing, not a freeze result. **Join:** the accepted backend, M1.3a's outlined corpus and real composer outputs for the complete ordered sweep, including S6 re-selection inside every variant. Only that join publishes a freeze report.
    * **Contract amendment authored:** section 1 distinguishes recipe acts from report decisions; FD-2 states its no-default ground; G-13 requires S6 reselection in every knob-moving variant, including FD-9. The analyzer reads both break-even thresholds from their register/prose owners and refuses missing, duplicate or invalid values. Its generated record replaces the stale hand-maintained skeleton. The quarantine gate and focused tests pass; producer outputs and the final sweep remain open.
    * What remains is the three inputs and the runs over them, and every form is declared rather than open: the sidecar stream is [§4](docs/implementation/contracts/freeze-measurement.md#4-the-emitter-provenance-schema)'s eleven fields, one tab-separated row per emitted instruction site under a header naming them in that order, with the closed producer enumeration the backend declares and the report reprints; the link map is `site_id`, address, bundle and slot; and the encoded image is its bytes beside the composer's per-site entry-and-escape table. M1.2's backend emits the first and M1.4′'s composer the other two, each against a header the analyzer refuses to read positionally, because a stream whose columns moved would be read into the wrong labels and a mis-stratified hit rate that is precise is the failure [§4](docs/implementation/contracts/freeze-measurement.md#4-the-emitter-provenance-schema)'s schema exists to prevent.
    * **The sweep is what the re-price is against.** FD-1 and FD-2 are one cross product of seven candidate sizes against two site-varying policies against three bundle geometries, FD-3 through FD-9 are seventeen one-knob variants over the FD-3-admitted baseline, every one of them re-runs S6 inside itself ([§3](docs/implementation/contracts/freeze-measurement.md#3-the-composition-recipe)), and a closing pass at the admitted configuration sits on top of all of it. What that buys is the realized dictionary the freeze records and the proof is taken with; what it costs is machine time rather than attention, and the attended half is the harness that drives it and the reading of what comes back.
    * The run resolves the contract predicates that still name absent producer measurements; the analyzer's generated report owns their current membership and count.
    * If HoldFast becomes the primary producer before the final freeze, `M1.8b`'s existing FD-1/FD-2 dictionary selection and FD-8 fusion-adjacency histogram absorb its narrower emitted mix without amending the frozen profile; HoldFast-motivated stateless custom opcodes (`CopyRepresentation` CBO copy, checked arithmetic, or reopening `R-15-007m`/`R-15-036n`) remain outside `R-15-014a`'s closed delta and require emitted-mix evidence plus an `R-18-034` amendment ([HoldFast acceleration disposition](docs/background/architectural-alternatives.md#jop-and-holdfast-monoculture-hardware-acceleration-decline-a-holdfast-isa-keep-acceleration-inside-rv64cheri-spatial-sram-and-kami-fixed-function-units)).
* [ ] **M1.10 · Admit the toolchain onto the platform it targets**
  * `M1.10-i` formalizes distribution-route license screening, closure audits requiring named sub-ports over `unsafe` exceptions, bounded resumable `R-08-046` pass activations with non-execute outputs, `ReadingA`/`ReadingB` and `R-08-014`/`R-08-018a` pool-sharing rules, and host-vs-device bootstrap reproduction receipts (retaining `R-06-014` De Bruijn root relocation) in [ResidentToolchain.v](proofs/ResidentToolchain.v) and delivers the bounded GC-free C17 coordinator (`components/resident-toolchain/`) under ASan/UBSan and compiled mutation controls; `M1.10-ii` retains native purecap compiler/prover porting, live target pool exhaustion, and on-device self-build admission on M6.10.
  * [ ] **M1.10-ii · Port resident compilers and prover and run on-device self-build** · 26 h, range 16–36 · X · after the M8a gate
    * **Resident distribution route.** Pursue the [HoldFast direct backend](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25dd) and [verified self-hosting](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25dk). The [route decision](docs/implementation/comparisons/resident-backend-distribution.md#7-resident-route-decision) assigns backend and bootstrap qualification to their HoldFast owners. Q25ba and Q25bb use the contained compiler for development evidence. Resident incorporation and qualification remain post-M8a and start with the [distribution terms](THIRD-PARTY.md#compcert-and-secomp).
    * **Functional Rust source:** consume the selected `upstream/cheri-rust` baseline and its accepted RV64 adaptation when the certifying Rust producer is admitted. Do not reconstruct its host-side capability port in this resident item. [The source qualification](docs/assurance/proof-reuse/languages.md#cheriot-rust-selected-functional-capability-aware-compiler-baseline) retains source/dependency notices, the absent compartment APIs and every target/certificate duty. This item's pool, activation, admission and bootstrap obligations are unchanged; a host compiler build supplies none of their acceptance evidence.
    * **Research handoff:** the [bounded resident-pass leads](docs/performance/toolchain-residency.md#research-leads-for-bounded-resident-passes) give the proof and cost comparisons for parallel matching, graph reachability, recomputation and catalytic algorithms. They supply no measured reduction of the declared pools; result equivalence, restoration and bounded target activations remain this item's work.
    * **Start:** landed `M1.10-i` (`ResidentToolchain.v`, `components/resident-toolchain/`), the accepted HoldFast backend and verified bootstrap (`Q25dd`–`Q25dk`), the emitted-mix assembler and composer (M1.4′), the admission checkers M6.2a and M6.2b own, and R-13-027a's composition-mode and pool contract. **Owns:** the certifying compilers and the prover as admitted compartments of a composed roster: their own closures' admissibility, their pools, their activation shape, and the receipts each one's own admission produced.
    * **Read the licence of every component this item would put on the device, before porting it, because this is the incorporation that makes shipping it distribution.** M1.1a's discipline applies with a changed destination: [THIRD-PARTY.md](THIRD-PARTY.md) keeps CompCert through SECOMP and Vélus as contained external producers this repository does not distribute, and a product image carrying them is distribution under agreements whose verified passes sit outside the dual-licensed subset, so R-18-004e is met on an independently implemented backend, on a separate agreement, or on a component restricted to the enumerated subset. The reading is this item's first act and its outcome can refuse a component rather than schedule work on it; a port begun before it is the one mistake the plan's licence rule says nothing downstream repairs.
    * **Execute:** Audit the closures before porting them. Each toolchain component is ordinary Tier-2 contained code, so the three obstacles [the porting guide](docs/implementation/userspace-porting.md) states apply to it as to anything else, and the audit runs over the whole closure: `unsafe` sites, ambient authority, and every place the component expects a filesystem, a subprocess or a host allocator. Take the smallest component that closes a loop first, the type-checker over an already admitted artifact, before the compilers that emit one.
    * **Bound each pass** with a step budget, resumable state and a declared pool. Use the [shared pool accounting](#pool-accounting-across-clients) to record per-pass peaks. Exercise duplicate outstanding loans, a stale close after reuse and the declared exhaustion action with backing in quarantine and preserve the running generation.
    * **Rebuild the actual compiler closure.** Use Q25dk's [verified bootstrap](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/extensions/unified-source-contract.md#bootstrap-and-qualification) from the reviewed seed through successive compiler images. Rebuild on the device with Menhir unavailable. Admit the result with the installed checkers and compare each output and receipt with the corresponding host build. For components still using the contained compiler, bind the host build to Q39's locked switch. Require byte-for-byte reproduction and record the cause of any difference. Retain the [independent bootstrap checks](docs/implementation/comparisons/resident-backend-distribution.md#5-evidence-required-for-on-device-offline-self-build), including diverse double compilation and measured boot. Record the remaining De Bruijn trust root under R-06-014.
    * **Check:** every component admitted at its declared tier with its certificate, no compartment holding execute authority over its own output, each pool's exhaustion exercised at its declared threshold, and the self-build producing an artifact the on-device checkers admit. **Join:** M6.10 consumes these compartments as the composer's producers; Q26 prices what they occupy.
    * **Done when** a composed roster carries the toolchain, the self-build runs inside its declared mode and pools, and the closure audit's residue is assigned rather than absorbed: a component that cannot shed its host assumptions is a named sub-port with its own estimate, never an `unsafe` exception.

**M1 subtotal:** 194.8 h · 4% · 113.8 h complete · open range 50.5–111.5 h.

### M3 · Boot chain

RoT core + firmware ([§2](#2-root-of-trust-sail-scalar-rv64cheri-core--coq-firmware)), M-mode firmware ([§3](#3-m-mode-firmware-coq)), crypto core ([§4](#4-verified-crypto-core-coq)) → the golden emulator reaches the Machine-mode kernel.

* [ ] **M3.6 · RoT discharge and admission sequence**
  * R-15-247d's crown-jewel specification uses R-15-198's sequence table: hold requesters in reset → discharge tag plane → fixed worst-corner dwell → one completion read → fail-stop on a negative result → domain addressable. Then admit data sanitization separately before measured execution.
  * Covers cold boot, watchdog reset, deep-sleep wake, every OFF→ON transition involving a second-class domain, and the R-15-247q mode-exit path. The retained re-entry R-15-190b adds, a domain re-admitted by a read of its tag plane rather than a discharge, is Q33's case and extends this statement there.
  * **Measurement split:** state/refute sequence order and refusals now; success/timeout timing invariance under changing discharge speed needs R5's repaired macro.

  * [ ] **M3.6b · Close the discharge-speed invariance** · 10.5 h, range 7–14 · I · after the M8a gate
    * **Execute:** Prepare timing observation and success/timeout harness cases from M3.6a and M0.16 while R5/M9a run. Synthetic responses check the harness only. Join the qualified macro and admitted activation set for physical invariance; R1c-ii's modeled sequencer does not wait on this measurement.
    * Close discharge-speed invariance against R5's macro evidence and M9a's droop model.

**M3 subtotal:** 74.2 h · 2% · 63.7 h complete · open range 7–14 h.

### M4 · Kernel

Gallina microkernel ([§5](#5-kernel-coq)), exercised through the existing host oracle and one purecap instance on Sail. R2 adds the multi-instance checks on RTL.

* [ ] **M4.4 · Bring up one isolated C instance per emulated core**
  * The children separate the finite scalar acceptance predicate from broader target duties. Their planning weights divide the existing budget; the allocation is an engineering judgment, not a measured actual.
  * [ ] **M4.4b · Complete the broader kernel target duties**
    * The children retain every broader duty below and divide the existing estimate without claiming a saving. M7.1's scalar roster consumes M4.4a and M4.4b-i; group/elastic and V/M completion keep their own consumers and acceptance. R2 retains multiple instances, and duration retains its static proof owner.
    * [ ] **M4.4b-ii · Complete group and elastic executive duties**
      * `M4.4b-ii-a` delivers the additive GC-free C17 group/elastic executive and general CSR roster restoration module passing ASan/UBSan, EEVDF rational oracle checks, and compiled mutation kills; `M4.4b-ii-b` retains target CHERI-CompCert primitive lowering, `vmclear` Sail execution, and Q34 desktop consumer joins.
      * [ ] **M4.4b-ii-b · Lower group and elastic executive duties to purecap target** · 0.6 h, range 0.4–0.8 · X
        * **Start:** landed `M4.4b-ii-a` C17 elastic executive, `Q34b` accepted dispatch/share proofs, and target compiler primitive bindings. **Owns:** remaining purecap target lowering, real `vmclear` execution checks, and target controls for group rotation, incomplete restoration, and cross-application boundary state. **Join:** the corresponding compiler primitives, M4.4b-ii-c's table controls, and Q34d-ii/Q34e-ii's native yield path and installed desktop image. This child does not gate the single-partition scalar roster.
        * **Target preflight:** the sealed Q39 compiler passes the nine typed `vmclear` controls and Sail matches the standing [scrub](corpus/platform-scrub.s) and [core-class](corpus/platform-coreclass.s) traces. The [elastic restore verifier](kernel/README.md#under-the-contained-compiler) now uses a distinct exact-value-and-tag comparison seam; the native sanitizer and differential controls independently perturb all 32 values and all 32 tags and kill both omission mutants. The Q39 compiler independently refuses `cseqx` as an unimplemented external call, and the full unit reaches an aggregate-convention refusal rather than accessing host-only fields. Admitted comparison and calling convention, actual register/CSR observation and installed desktop joins remain required.
      * [M4.4b-ii-c](docs/implementation/completion-log.md#m44b-ii-c-qualify-elastic-schedule-table-operations-on-purecap) accepts the standalone purecap permutation and major-frame table and rung swap.
    * [ ] **M4.4b-iii · Complete V/M context restoration** · 2 h, range 1.2–2.8 · X
      * **Selected analysis adapter:** [Sailor's state-dependency and generated-test structure](docs/assurance/proof-reuse/hardware.md#hw-17-sailor-dependency-analysis-and-context-switch-test-generation) is the first source to adapt when a class needs an additional architectural-state inventory. Reuse the existing model-derived restore controls and source-owned roster; do not construct another analyzer or duplicate completed scalar tests. [The disposition](docs/background/architectural-alternatives.md#context-state-analysis-starting-point) requires a bounded same-M-mode authority/coverage comparison and a caught omitted-state defect before a broader adapter is commissioned. The small existing range retains all target duties and receives no source-only discount.
      * **Start:** the reviewed class-specific context and primitive contracts. **Owns:** vector/matrix state, their nameable CSRs, pending-state installation and `vmclear` bindings for the admitted V/M shapes. **Check:** generated class-specific restore and refusal controls establish exact values/tags, clearing and boundary state on the target. **Join:** M10 class support and its executable compiler primitives. This child does not gate the scalar roster.
  * **Scalar inputs:** reuse [M4.4a's finite target and host evidence](docs/implementation/completion-log.md#m44a-execute-the-bounded-scalar-kernel-composition), [M4.4b-i's scalar trap/restart join](docs/implementation/completion-log.md#m44b-i-bind-scalar-restart-and-service-effects) and [the kernel trace predicate](docs/implementation/contracts/service-authoring.md#2-single-kernel-instance). M4.4b still owes general CSR and pending-state restoration, R-11-023's permutation and R-11-024's table swap, R-07-037b group dispatch, R-07-037g elastic dispatch and V/M restoration.
  * **Switch-entry qualification:** the [Griotte comparison](docs/assurance/proof-reuse/hardware.md#hw-20-griotte-callreturn-and-relational-compartment-reasoning) supplies R-15-069's proof-reading input. Bind a selected edition and loader-final assumptions before mapping the local call, synchronous fault and unmaskable timer cut. The local witnesses must distinguish return, fail-stop and cleanup before a fresh activation. Preserve the scalar evidence above as evidence for its original cases.
  * **Revocation interface:** consume Q22a's resident-register, saved-context and loan-completion predicate on the single-hart path; an epoch mark alone cannot witness semantic completion. Connect the barrier-sanitized saved image or defined filtered load result to `PartitionContext`'s exact value/tag restoration: total restoration alone establishes no removal of stale authority. Price any additional runtime or oracle work at entry. R2 owns the multi-hart/proxy join, and this item's existing partition/switch tests do not claim that evidence.
  * **Execute:** Author partition, restore and executive packages against one agreed ABI and the existing oracle while compiler/firmware work proceeds. Reuse the corpus driver and generated register inventory. Return handoff or compiler defects to their owners instead of repairing shared producer files concurrently.
  * **Remaining validation:** R2 checks instance disjointness and absence of shared mutable kernel data under R-07-003 and R-07-004. [The cyclic-executive model](proofs/CyclicExecutive.v) owns static slot-duration bounds under R-11-006 and R-11-009.

**M4 subtotal:** 42.3 h · 1% · 39.7 h complete · open range 1.6–3.6 h.

### M5 · Storage and objects

Journal/index/FS ([§7](#7-filesystem-coq)) and the content-addressed object store + transactor ([§6](#6-ostree-style-object-system--update-transactor-coq)); system-integrity instance first, then user-data.

* [ ] **M5.3 · Run system-integrity and user-data instances on the emulator**
  * **Executable index obligation:** implement the selected Bε index or the transaction-batched CoW B+ tree (`ExecutableIndex.v`, `components/storage/`, R-10-004), with key/separator routing, balance, insertion, replacement, split, buffered flush where applicable, and bounded allocation. Both storage instances must use that one body. Compare lookup and update results with M5.1's logical map, exercise splits and retained snapshots, reject cyclic, over-depth and out-of-range node references, and establish the concrete tree's correspondence to the map before target admission. M5.1's sorted association list is the oracle, not this implementation; its structural guard does not establish ordering, balance or operation costs. Scope and price independent implementation children at entry if this existing storage package cannot carry them.
  * **Recovery policy and proof:** R-10-002a requires authenticated complete prefix redo, durable checkpoints before acknowledgment or reuse, and preservation of acknowledged work across ordinary reset. `StorageRecovery.v` proves policy-independent agreement, bounded selection and exact complete-manifest admission. [Recovery policy](docs/implementation/storage-recovery-policy.md) · [Storage recovery proof](proofs/StorageRecovery.v)
  * **Index comparison input:** [Q22f's bounded predicate](docs/implementation/comparisons/storage-index.md) retains Bε provisionally for singleton unbatched writes under full-block redo double-writing and wires in the plain CoW B+ tree (`ExecutableIndex.v`, `components/storage/`) wherever L0 transaction batching (`width >= 4`, executed in a single top-down sorted-batch CoW pass via `vos_tree_insert_batch`) or direct out-of-place CoW shadow-paging (`p + 1` writes, two barriers) satisfies the endurance and slot-WCET floor (R-10-004). Fix the actual geometry, application batching, acknowledgement/recovery policy, authenticated block-service costs and NAND amplification before re-evaluating its resource bounds; the synthetic comparison selects no production recovery policy and assigns no second filesystem implementation.
  * **Block-device evidence:** the Sail implementation covers PIO read, write and flush, complete-access validation before splitting, external progress, bit tears, reset priority and stale-event fencing. The model build and bundled runtime tests passed at `92aa28da6407b04c48955e9453a944e5c390459f`. M5.3a–M5.3c cover payloads, reset boundaries and capability refusals. M5.3d records persistent reopen evidence at the device boundary and owns authenticated storage recovery on the composed target. [Block-device contract](interfaces/block-device-contract.md)
  * **Execute:** Take the recovery-policy and block-device contract decisions first, with separate reviewers. Then implement the modeled device and policy-independent storage packages concurrently. Share the device contract with R1c-ii; close crash/recovery only against its real implementation and the settled policy.
  * **Dispatch. Start:** M5.1/M5.2's statements and the writable predicate below. **Owns:** separate work packages for the recovery-policy decision, the block-device contract and model, and storage lowering and its two-instance harness. Review the recovery decision and the block-device command, completion, error and reset semantics before implementing either; an MMIO address alone supplies no device contract. Storage logic that does not choose a recovery arm can be authored and host-checked in parallel with M4.4. **Check:** the local storage oracle and device-contract cases, followed by the complete target predicate. **Join:** the settled recovery policy, a functioning modeled block device, the required executable crypto, and M4.4's kernel interface and target instance. The packages remain within this estimate until entry re-prices independent child cells; the absent device is not silently charged to R1c-ii's RTL work.
  * **Two-instance acceptance:** one `run.py model corpus` run over the composed image must show (1) one parametric L1 index body at two instantiations, using the composer's link map (R-10-003); (2) a hash-mismatched system-integrity object read refused through HTIF before bytes return (R-10-001); and (3) different per-domain digests for byte-identical payloads in both instances (R-10-016). The last observes domain separation unavailable to a single-instance run; within-domain determinism, cross-domain incomparability and uncomputability without the domain key remain R-10-016's obligations.
  * **Crash-recovery acceptance:** run the installed storage and protected crypto path against persisted medium bytes after ordinary resets and corruption. Check preservation of acknowledged work after ordinary reset and refusal of corrupted records before releasing bytes. The Sail device supplies explicit fault inputs and exposes the resulting medium bytes. M5.3d-ii owns the remaining installed-image join. [Recovery policy](docs/implementation/storage-recovery-policy.md) · [Sail block device](model/model/sys/block_device.sail)
  * [ ] **M5.3d · Integrate persistent storage and run both target instances**
    * `M5.3d-i` completes authenticated typed `VOSTYP01` CoW B+ tree publication, crash-cut recovery, compaction, and two-instance domain separation in host C17; `M5.3d-ii` retains purecap Sail target execution of both instances through the real compiler, kernel, and boot harness plus Gallina C-refinement closure.
    * M5.3d owns the contained filesystem and protected system-integrity reader parts of the [pre-M8a storage role split](#production-admission-foundations), with M5.4 supplying the transactor boundary and M7.1a/d the installed mapping.
    * **Layout and recovery checks.** The `storage-index` tooling reports [matched patch replay](docs/implementation/comparisons/storage-index.md#extent-layout-qualification), physical occupancy and parity placement. Keep the refusal cases in `test --only test_storage_layout` and `test --only test_storage_placement`. Compare the candidates at the installed measurement boundary before changing the format.
    * **Reader continuity.** `test --only test_storage_typed_device` checks [predecessor interpretation](docs/implementation/storage-recovery-policy.md#predecessor-interpretation) on frozen two-volume bytes. Carry its unchanged-byte and changed-meaning controls into the target campaign.
    * [ ] **M5.3d-ii · Run both storage instances and crash recovery on the purecap target**
      * [M5.3d-ii-a](docs/implementation/completion-log.md#m53d-ii-a-qualify-ordered-storage-pio-and-durable-reopen-on-sail) accepts the qualified ordered PIO controller and persisted-medium reopen at the standalone device boundary.
      * The Q39 typed compiler lowers ordinary writes to caller-owned byte storage and typed fields. It refuses volatile fields (`source builtin has no admitted typed operation`), calls to a separate assembly wipe (`external call has no admitted implementation`) and ordinary byte views of the full core's typed aggregates (`pointer cast changes the retained effective object type`). The target route needs a compiler-visible erasure effect or a checked final-byte binding for each typed extent, with complete stores and tag clearing through optimization. The return path also owes erasure of secret register and spill copies. Focused WSL storage crypto and publication checks pass. [Scalar memory operations](docs/implementation/contracts/compiler-source-values.md#4-memory-copies-and-destructive-overlap) · [Secret erasure](docs/spec.md#r-05-126d)
      * [The standalone storage crypto erasure replay](docs/implementation/completion-log.md#standalone-storage-crypto-erasure) accepts exact slot clearing and refusal of insufficient core authority. M5.3d-ii-b retains protected entry and installed slot authority.
      * [Fixed typed publication dispatch](components/storage/README.md#fixed-typed-publication-dispatch) removes the mutable operation table and binds both volumes to the canonical codec and tree entries. The focused WSL device, publication, resident receipt, scalar and correspondence controls pass with the direct source closure and retained defect controls. M5.3d-ii-b-i supplies the fixed typed PIO durability dispatch; installed persistence authority, protected crypto transport, installed stack/capability placement, target execution and refinement remain open.
      * [Typed PIO recovery](components/storage/README.md#target-lowering-preflight) resolves the canonical decoder directly. The native two-volume controls preserve device bytes and protect all-zero ciphertext extents. The matched development compiler reaches the external implementation check. Assembly still needs the admitted source closure and composition-bound code authority.
      * [The typed codec and tree stack audit](components/storage/README.md#target-lowering-preflight) binds the retained development assembly and measures per-entry static stack displacement. Installed sizing still needs exact publication and persistence targets, protected crypto, switcher and interrupt paths, and exact stack capability placement.
      * [The typed codec and tree preflight](components/storage/README.md#target-lowering-preflight) reproduces the old typed-copy refusal and then assembles the complete codec, reader and updater with the retained development compiler. Native tree and two-volume recovery controls pass. The full call-path stack budget, installed placement, typed publication and device wiring, protected crypto and qualified execution remain open.
      * [The numeric index lowering preflight](components/storage/README.md#target-lowering-preflight) compiles and assembles the complete codec, reader and updater with the retained development compiler. Bounded traversal clears the recursion refusal, and the emitted call graph supplies the numeric unit's static stack requirements. Installed stack placement, typed publication, protected crypto and device wiring, qualified target execution and refinement remain open.
      * [Typed PIO reopen](components/storage/README.md#typed-device-layout-and-codec) refuses foreign, inactive and out-of-range crypto slots before device I/O in both native volume controls. The [numeric node and typed entry codecs](components/storage/README.md#target-lowering-preflight) emit and assemble typed purecap streams with the retained development compiler. Native controls preserve the wire bytes and refusal behavior. The full target source closure, protected switcher and installed slot and device wiring remain required.
      * [The typed PIO reader](components/storage/README.md#typed-device-layout-and-codec) reads the authenticated extent's blocks from the live device and releases bytes only after the shared crypto and content checks. Native controls exercise both volumes, corruption, lost read acknowledgment and recovery after reset. Installed purecap authority and two-instance target evidence remain open.
      * [The typed device codec and PIO adapter](components/storage/README.md#typed-device-layout-and-codec) fit two disjoint volumes, reserve the nonce generation before sealing, and place new payloads in disjoint blocks. Native controls preserve acknowledged bytes across every completed write of a later multi-block insert and refuse exhaustion, overwrite and publication without placement. The same controls retain the independent Fresh seal, redo recovery, lost acknowledgment and failed flush. Installed device and crypto authority, workload costs, qualified target execution and refinement remain open.
      * [The storage-facing crypto interface](components/storage/README.md#storage-calls-to-the-crypto-core) makes the key-bearing state opaque to storage. Checked calls supply domain metadata and recover epoch evidence only for the authenticated proposed state. Focused native controls pass across both domains, recovery and resident reads. The installed crypto compartment remains open.
      * [ ] **M5.3d-ii-b · Install and qualify both storage instances and crash recovery**
        * [M5.3d-ii-b-i](docs/implementation/completion-log.md#m53d-ii-b-i-bind-typed-pio-durability-to-a-fixed-source-dispatch) accepts fixed typed PIO durability at the source and native comparison boundary.
        * [ ] **M5.3d-ii-b-ii · Install the protected storage and crypto closure on target**
          * [M5.3d-ii-b-ii-a](docs/implementation/completion-log.md#m53d-ii-b-ii-a-qualify-the-current-typed-index-assembly-and-static-stack-bounds) accepts the qualified current typed-index assembly and its static direct-call stack bounds; installed sizing remains open.
          * [M5.3d-ii-b-ii-c](docs/implementation/completion-log.md#m53d-ii-b-ii-c-bound-the-qualified-pio-caller-and-its-target-stages) bounds the qualified target PIO caller together with its C stages and matches the prior replay bytes.
          * [M5.3d-ii-b-ii-d](docs/implementation/completion-log.md#m53d-ii-b-ii-d-check-independent-base-reads-from-reopened-typed-volumes) exercises the contained extent entry and protected reader on reopened native volumes.
          * [M5.3d-ii-b-ii-e](docs/implementation/completion-log.md#m53d-ii-b-ii-e-authenticate-reopened-base-paths-with-a-purecap-reader-and-isolated-sha-256) checks protected reads of the selected successor, descendant and fallback on both reopened volumes.
          * [ ] **M5.3d-ii-b-ii-b · Install and qualify the two-instance protected storage closure** · 1.9 h, range 1.6–2.2 · I
            * The [resident switcher](components/storage/resident-reads.md#protected-calls-during-purecap-resident-completion) now runs both storage instances and the separate crypto core between the [kernel lifecycle and protected copy](tools/composer/README.md#single-image-scalar-replay). It checks selected slots, live keyed digests and scrubbed returns. The native successor lookup, fixture provisioning and switcher remain development inputs.
            * [Protected digest calls](components/storage/README.md#protected-digest-calls) cover payload and receipt inputs. The switcher refuses the wrong slot, length or output authority before entry. Installed tree authentication across the PIO service, key installation, seal/open through the real callers and installed kernel authority remain open.
            * The [target crypto core](components/storage/README.md#storage-executable-boundary) lowers as a whole. Separate Sail runs replayed authenticated extents in both domains and confirmed exact slot and domain-array erasure, tag clearing and invalid-slot refusal.
            * **Start:** M5.3d-ii-b-ii-a, M5.3d-ii-b-i and the parent's other inputs. **Owns:** all remaining installed source, stack, authority, crypto and updater-refinement work. **Check:** the parent's actual two-instance, crash-recovery, cost and refinement predicate on the golden emulator. **Join:** the boot and kernel dependencies and Q44-ii.
        * The [two-volume controller replay](components/storage/README.md#modeled-device-pio-client) recovered acknowledged generation 2 in both domains after an interrupted delete. A fresh target reader returned the modeled medium to the native typed recovery path. Corrupt ciphertext withheld the affected value and preserved the peer's data. Installed protected storage and crypto calls and updater refinement remain open.
        * The [finite typed-updater comparison](components/storage/typed-correspondence.md) checks seven compiled C operations and all 56 path probes against the executable Gallina index, including retained roots, flattening and matching refusals. Both focused WSL cases pass, including locked compilation, kernel rechecking and the changed-value control. Full C/Gallina refinement and the installed protected two-instance target join remain required.
        * **Start** with M5.3d-i, Q44-i, M5.3a–M5.3c, the [architectural reopen campaign](docs/implementation/completion-log.md#architectural-block-device-reopen) and M5.3d-ii-a's qualified controller. **Owns** the installed storage source closure, typed publication and device bindings, and C-to-Gallina refinement of the typed updater to [ExecutableIndex.v](proofs/ExecutableIndex.v). Install the separate crypto-core compartment with protected entry points and slot authority for calls from both storage instances under the [storage crypto interface](components/storage/README.md#storage-calls-to-the-crypto-core). **Check** the parent's two-instance and crash-recovery predicates on the golden emulator through `run.py model corpus`, including the shared index body, domain separation, corruption refusal before release and recovery of acknowledged work. Record composition-bound costs and index-selection measurements. **Join** the qualified compiler, M4.4b-i kernel interfaces and M3.5b boot chain for M7.1a and Q44-ii.
* [ ] **M5.4 · Implement the object store and update transactor**
  * `M5.4-i` completes the binary-ID `TxIndex` and path-local Merkle reader proofs in `ObjectTransactor.v` plus the bounded GC-free C17 transactor; `M5.4-ii` retains purecap target integration with M5.3, M3.5, and M6.2b/c.
  * M5.4 supplies the protected A/B-transactor boundary and boot-root/anti-rollback publication to the [pre-M8a storage and generation scopes](#production-admission-foundations).
  * [ ] **M5.4-ii · Integrate update transactor on purecap target with storage, boot and witness checks** · 6 h, range 4–8 · I · after the M8a gate
    * Exercise [predecessor interpretation and migration](docs/implementation/storage-recovery-policy.md#predecessor-interpretation) across the upgrade and fallback paths with M5.3d's retained roots.
    * Compare [independent media readback and measured boots](docs/implementation/contracts/object-transactor.md#persistent-update-and-fallback-observations) for healthy, fallback and refused trials. Preserve lock state, the witness pin and anti-rollback guarantees across resets.
    * **Join:** M5.3d-ii's executable storage, M3.5's boot/counter path, M6.2b/c's admission and witness-evidence adapters, and Q44-ii's retained-read interface for the end-to-end update, health-fallback, and rollback target corpus.

**M5 subtotal:** 45.8 h · 1% · 37.9 h complete · open range 5.6–10.2 h.

### M6 · Userland spine

Init/supervision tree ([§8](#8-init-system-the-static-supervision-tree-lustre-via-vélus)) brings up the reference components; admission checker ([§9](#9-admission-checkers-cheri-tal-type-checker--coqmetacoq-proof-kernel)) validates the package set; the package composer emits the finite typed handler/translator graph and pre-admitted media templates, and the contained object router exercises private namespaces, intents, live queries, deterministic translation caching, and protocol-bound credential handles over the existing IDL and rings.
The ring data plane is brought up in its contract order: the common ring schema and lifecycle authored in the IDL profile with the reference client/server bindings and Coq interface skeleton generated from it, then one copy-based service carrying the SPSC, notification, and capacity proofs, then one DMA service adding the extent, cancellation, teardown, and quiescence proofs, so the contract's constants and generated-proof interfaces are validated on two real services before every other server rides them. No service is grandfathered: one that cannot state its finite capacities, lifecycle semantics, cleanup bounds, and per-operation WCET is not admitted through the ring profile.

* [ ] **M6.1 · Build the init supervision tree in Lustre via Vélus**
  * **The reference and final lowering have distinct owners.** [§8](#8-init-system-the-static-supervision-tree-lustre-via-vélus) keeps the Gallina state machine as the host-side oracle. M6.1b owns the final Lustre/Vélus producer; M7.1b owns its executable supervisor integration, or the existing C route if the bounded compatibility trial refuses the final route. M6.0a's containment still governs every use of Vélus. Existing C host work remains useful evidence and earns no retrospective estimate discount.

  * [ ] **M6.1b · Lower it through Vélus**
    * The Lustre node and the Vélus → Clight → CHERI-CompCert lowering, taken on Inria's own terms per M6.0a.
    * **Contained Vélus:** Vélus remains a nonredistributed build-time producer; Lustre retains its structural WCET, determinism and causality argument. Convey derivatives only on Inria's terms. The [Gallina oracle](#8-init-system-the-static-supervision-tree-lustre-via-vélus) is also the fallback if that grant becomes unavailable.
    * **Licence boundary:** fork on the licensor's §4 terms, preserving the instrument and distributing derivatives under its same terms, as `upstream/SECOMP` does; convey nothing from this tree. §3's noncommercial condition applies to every use and §7 terminates noncompliance without notice. A changed release purpose needs a new grant, a product decision outside this cell; the [Gallina model](#8-init-system-the-static-supervision-tree-lustre-via-vélus) keeps alternatives available.
    * [ ] **M6.1b-ii · Complete the selected Vélus supervisor lowering** · 6.5 h, range 4–9 · X · after the M8a gate
      * **Dispatch. Start:** M6.1b-i's route decision, M6.1b-iv's rewritten exchange result, the reviewed lifecycle/effects contract and contained toolchain. **Owns:** the complete Lustre node and Vélus → Clight → CHERI-CompCert producer. **Check:** complete lifecycle comparison against the Gallina/C oracle, accepted/refused fault and restart cases, bounded target lowering, the unchanged required producer evidence, and a record of which Vélus theorem, if any, and in which mode, covers the Clight AST the producer generates, stating that the printed, normalized and rewritten text the accepted compiler parses stays outside every theorem (F-467). **Join:** M7.1b reuses the common manifest, effect bindings and generated fixtures for the final supervisor.
      * M6.1b-iii owns the exchange normalizer and M6.1b-iv its `switch` rewrite; this cell prices the rest of the complete producer.
* [ ] **M6.2 · Refine admission checkers to CompCert-C**
  * **Offline-admission split:** measured boot verifies the signature of a statically composed, offline-admitted image without re-admitting it. Thus only composition-time admission precedes M8a; the device CIC kernel follows it. R-13-001c leaves the composer untrusted and requires ordinary checks when the device names/fetches/adopts a roster. Bring-up's thin/stubbed Tier-0/1/2 derivations do not justify adding a proof-term checker to the boot path.
  * Composition-time admission keeps the on-device checker's qualification and implementation behind M8a. M6.2b's children price the remaining checker work; neither its source survey nor M6.2a's statement artifact supplies an implemented checker.

  * [ ] **M6.2b · The on-device CIC kernel, refined**
    * The [MetaRocq source](docs/assurance/proof-reuse/languages.md#metarocq-a-verified-pcuic-checker-with-explicit-normalization-premises) supplies a checker interface with normalization premises, not an already qualified local checker or its GC-free native refinement. Separate that qualification from implementation. Both children reuse M6.2a's admission records; target integration joins M1.2f and actual derivations rather than building another offline-admission path.
    * [ ] **M6.2b-0 · Establish the bounded CIC foundation**
      * **Research handoff:** use the [certificate-cost boundary](docs/assurance/cic-checker-qualification.md#research-boundary-for-certificate-and-checker-cost) when considering new proof systems or solver certificates. Restricted lower bounds and class conjectures discharge none of the checker's metatheory; compare concrete translations over the retained corpus.
      * **Start:** M6.2b-i's [immutable source and premise disposition](docs/assurance/cic-checker-qualification.md) and the actual exported proof corpus. **Owner:** a dedicated CIC metatheory and bounded partial-checker lane; M6.2b-ii consumes its accepted result.
      * **Owns:** a fixed supported subset containing the required real proofs, a correct executable guard and all seven preservation laws, both normalization families or a proved bounded partial replacement, and native transitive assumption audits of the instantiated entry constants. No new axiom is admitted to R-05-163.
      * **Execute:** Follow the [bounded foundation route](docs/assurance/cic-checker-qualification.md#bounded-foundation-execution-route): inventory the exported dependency closure, freeze the profile and proof obligations, then test a proved bounded partial checker against a difficult real recursive proof before widening coverage. Use the [conversion, partial-function and guard references](docs/assurance/proof-reuse/languages.md#bounded-cic-starting-points) as starting methods; source incorporation still needs qualification. Prefer positive soundness with explicit resource refusal over a general normalization project. Prove guard preservation separately, charge total work rather than recursion depth alone, and keep any conversion-certificate experiment within the same admitted judgment and budget contract.
      * **Decision checkpoint:** the [profile/metatheory decision](docs/assurance/cic-checker-qualification.md#profile-and-metatheory-decision) must compare calculi with actual exports, identify object features and each theorem's metatheory/assumptions, and distinguish removing the guard interface from encoding recursion within it. Require dependent computation, positive/refuting corpus cases and native instantiated-soundness assumptions before broad implementation. Failed corpus fit, unresolved premises or missing serializer correspondence require precise refusal/replan. No checkpoint-only completion credit or literature-based estimate saving is claimed; complete qualification gates M6.2b-ii.
      * **Published decision:** [the record](docs/assurance/cic-checker-qualification.md#the-published-profile-and-metatheory-decision) selects PCUIC at M6.2b-i's frozen flags, fixing universe, impredicativity, equality, inductive, recursion and primitive policy against `run.py cic-corpus` readings of proof-gate objects, with generated figures/predicates. The corpus has no axioms or section variables; register-owned R-05-163 stays empty, so no axiom-admission mechanism is needed. Reject CPP/FSCD `logrel-coq` for `ApexTheorem.T`'s second-order quantification in impredicative `Prop`: expressing it needs a proposition-changing translation. Retain eliminator-only encoding as a reviewed alternative, separating guard removal from relocated eliminator metatheory/corpus translation. All required structural/normalization proofs remain missing locally; acceptance soundness, bounded termination, total normalization, consistency and usability are separate questions. **Owed:** bounded checker conversion experiment, mutual/nested inductive reading, actual instantiated-soundness assumptions and serialized positive/refuting fixtures. This decision alone earns no completion or release of M6.2b-ii.
      * **Check:** concrete positive and refuting terms from that corpus, necessary retained computation, canonical profile containment and closed proof of the selected checker route. A source/serializer/foundation gap beyond this scope requires a reviewed replan or explicit refusal; no claim to prove general CIC normalization within this estimate is made. M6.2b-ii remains closed until the actual accepted checker and checked premises exist.
      * [ ] **M6.2b-0a · Decide the bounded checker on real serialized proofs**
        * [M6.2b-0a-i](docs/implementation/completion-log.md#m62b-0a-i-charge-the-native-recursive-fixture-and-check-composed-credits) checks prepaid work, arena and stack bounds against the native conversion probes.
        * [M6.2b-0a-iii](docs/implementation/completion-log.md#m62b-0a-iii-rebuild-the-recursive-wire-prefix-without-imported-declarations) reconstructs the ordered environment and checks conversion in an isolated native process.
        * [M6.2b-0a-iv](docs/implementation/completion-log.md#m62b-0a-iv-check-two-serialized-recursive-proofs-with-a-standalone-bounded-cic-fragment) checks a restricted judgment and cumulative costs on a diagnostic toolchain.
        * [ ] **M6.2b-0a-ii · Qualify the independent decoder, full judgment and instantiated soundness** · 20 h, range 8–32 · X
          * The [independent judgment](docs/assurance/cic-checker-qualification.md#independent-judgment-on-the-serialized-proofs) covers the recursive fixture fragment. The remaining estimate covers checked serialization and PCUIC correspondence (3–13 h), locked replay and remaining judgment and cost coverage (2–6 h), and instantiated soundness, assumptions and witnesses (3–13 h). Keep M6.2b-0b closed until the checkpoint passes.
        * The [proof export comparison](docs/implementation/upstream-prs.md#upstream-56) uses the same recursive proof and sealed-constant control as the checkpoint. Either export route must supply the ordered environment and opaque bodies to the canonical serializer.
        * **Resource trial.** Apply [Keel's prepayment rule](docs/assurance/proof-reuse/languages.md#bounded-checker-costs) to the recursive fixture. Start with HoldFast's [credit composition laws](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/resource_credits.v) for sequential work. Map actual decoder, environment and conversion steps to charges. Use `credit_split` to compose sibling allowances and `credit_soundness` to bound the sum. Reject a pair that fits separately but exceeds the shared budget. Charge repeated conversion and intermediate growth before work, and bound live arena and stack separately. Share this account with the [offline consumer](docs/implementation/contracts/production-admission.md#execution-and-evidence-before-construction).
        * **First interface:** establish the shared canonical decoder, ordered committed environment and cumulative work/working-set model for the checkpoint profile. Prove the actual serializer's correspondence from the source-exported term, proposition and environment to decoded forms, and bind encoding, serializer, decoder and cost-model identities to the real fixtures. This bounded checkpoint needs no M8a image; a missing bridge still triggers the existing refusal/replan, not an AST-only substitute or an unpriced expansion.
        * **Start:** the published profile decision, immutable source/premise disposition and actual exported dependency closure. **Owns:** the decisive checkpoint in the [bounded foundation route](docs/assurance/cic-checker-qualification.md#guard-scope-and-the-first-checked-example), including one difficult real recursive proof with dependent elimination, a paired conversion experiment accepting the original proof/environment, refusing the coherently committed sealed-constant control for unavailable conversion, and recovering acceptance after restoring the original environment; all inputs and refutations use actual serialized environments. **Check:** the candidate accepts the required positive cases, refuses ill-typed, unguarded and malformed neighbors at the intended boundary, checks at/below/above resource-boundary outcomes, and exposes the actual instantiated soundness entry's native transitive assumptions and inhabited hypotheses under R-05-163. An AST-only run, a theorem name without its instantiated assumptions, or a positive case that avoids necessary conversion fails this checkpoint. **Join:** M6.2b-0b opens only on the accepted checkpoint and a reviewed scope within its remaining budget. A missing theorem, serializer bridge or failed corpus fit returns a precise refusal/replan rather than an automatic expansion.
      * [ ] **M6.2b-0b · Complete the bounded foundation and corpus qualification**
        * <a id="cic-delivery"></a>**Entry for every child** requires M8a, the accepted [0a checkpoint](docs/assurance/cic-checker-qualification.md#guard-scope-and-the-first-checked-example) and a reviewed continue decision within budget. Develop i through iii concurrently against the same frozen checker interfaces. State cross-module premises explicitly and return a missing law to its owner. The joint proof in iv must discharge them all.
        * **Shared artifacts:** extend 0a's accepted byte/environment/resource interface across the required corpus and refresh affected evidence whenever its inputs change. Its qualification includes serialization and cumulative-resource correspondence; native memory realization stays in ii.
        * **Start:** M6.2b-0a's accepted evidence and frozen supported profile. **Owns:** the complete executable guard and seven preservation laws, both normalization families or the proved partial-checker replacement, complete required-corpus containment/usability, serialization/resource correspondence and instantiated-entry assumption closure specified by the parent. **Check:** the full qualification predicate and real accepted/refused corpus under the unchanged judgment, with cumulative work, arena and exhaustion obligations closed. **Join:** only the accepted complete foundation releases M6.2b-ii. The checkpoint and completion cells partition the existing estimate; the checkpoint alone earns no full-checker qualification or native implementation acceptance.
        * [ ] **M6.2b-0b-i · Prove the guard and its preservation laws** · 100 h, range 40–160 · X
          * Own guard semantics, the executable test, its correspondence including the environment field and all seven preservation laws. The [MetaRocq collaboration](docs/implementation/upstream-prs.md#upstream-55) can supply proofs only for matching statements and premises. Check the actual recursive exports, substitution and reduction cases and unguarded neighbors. Supply the proved guard instance to ii and iv.
        * [ ] **M6.2b-0b-ii · Establish conversion and checking soundness** · 120 h, range 48–192 · X
          * Own the selected profile's structural lemmas, environment prefix validity and conversion argument. Discharge both normalization families or the [proved bounded replacement](docs/assurance/cic-checker-qualification.md#partial-checker-proof-obligations) selected at 0a. Check necessary computation and sealed-constant refusal. Prove soundness for every accepted input over the guard and resource interfaces. Instantiate those premises in iv using i and iii.
        * [ ] **M6.2b-0b-iii · Extend serialization and cumulative resource proofs** · 80 h, range 32–128 · X
          * Extend 0a's [prepayment trial](docs/assurance/proof-reuse/languages.md#bounded-checker-costs) to the whole PCUIC check. Prove that every prepaid charge covers the work of its checker step, including fixed overhead and cleanup on refusal. The credit laws cover composition of charges. The checker still needs its own cost, termination and soundness proofs.
          * Own export-to-decoder correspondence for terms, propositions and ordered environments across the full corpus. Prove bounded termination, cumulative work, intermediate growth, arena bounds, refusal and budget monotonicity. Distinguish malformed bytes, ill-typed terms and exhaustion on the actual serialized fixtures.
        * [ ] **M6.2b-0b-iv · Qualify the instantiated checker over all required exports** · 60 h, range 24–96 · X
          * Join i through iii at one checker identity. Check complete profile containment and usability within declared limits, positive and refuting inputs and all resource boundaries. Audit the concrete soundness entry's inhabited hypotheses and exact native transitive assumptions under R-05-163. Deliver the qualified interface to M6.2b-ii only after the entire parent predicate holds.
    * [ ] **M6.2b-ii · Refine and integrate the qualified bounded checker** · 20 h, range 12–28 · X · after the M8a gate
      * Compare [CertiRocq's result-layout relation](docs/assurance/proof-reuse/languages.md#certirocq-verified-gallina-compiler-components) with the checker verdict and arena interface. Require a bounded refusal and wipe wherever the host theorem allows collector abort. Check the actual purecap lowering and transitive assumptions.
      * **Representation boundary:** consume the qualified foundation's decoder and resource contract. Own its concrete C representation, bounded work stack and arena, memory safety, cumulative native cost and wipe on every exit; do not replace the accepted byte interface with a second reader contract.
      * **Start:** M6.2b-0a/M6.2b-0b's fully qualified executable checker, checked premises and bounded serialization/resource interface, plus the required lowering foundations from their existing owners and Q35e's qualified C-refinement foundation, or, on its refusal, the repair that refusal prices once it has landed, with the review-gate acts F-463 and F-464 name. **Owns:** the GC-free CompCert-C representation, its proof against that accepted checker contract, and the actual proof-term ingestion and failure path. **Join:** M1.2f's target path and real derivations.
      * **Check:** native accepted/refused proof fixtures agree with the qualified checker, malformed and over-limit inputs fail closed, and the promised refinement constants replay under the project's assumption audit. Neither differential tests alone nor the parent source's dependent return type closes the refinement.
      * **Estimate boundary:** a conditional engineering range for this bounded connection, not for constructing an unavailable checker or a complete native proof chain. If qualification exposes a larger subset, missing serializer theorem or unavailable lowering rule, price that prerequisite before opening this child; do not absorb it by weakening the endpoint.
  * [ ] **M6.2c · Refine the local witness-evidence validator**
    * `M6.2c-i` delivers the bounded GC-free C17 witness-evidence parser, quorum/pin/transition/rebootstrap validator (`components/witness-validator/`), ASan/UBSan suite, and compiled behavioral mutation kills; `M6.2c-ii` retains CompCert-C/VST refinement, M5.4 transactor and storage integration, and purecap target acceptance.
    * [ ] **M6.2c-ii · Refine witness validator in CompCert-C/VST and integrate on purecap target** · 12 h, range 6–18 · X · after the M8a gate
      * **Start:** landed `M6.2c-i` (`components/witness-validator/`), Q22b's reviewed bounded policy/interface, M5.5's accepted model (`WitnessContinuity.v`), and Q35e's qualified C-refinement foundation (or its landed repair and review-gate acts F-463/F-464).
      * **Owns:** CompCert-C/VST refinement of the checkpoint, inclusion, consistency and transition reader against `WitnessContinuity.v`, persistent client-pin storage integration, and purecap target execution.
      * **Check:** refinement constants and target accepted/refused cases pass; malformed, over-limit, forged, stale, duplicate, foreign and missing evidence refuses without modifying the running generation. **Join:** M5.4's update transactor, executable storage durability, M1.2f's lowering path and the accepted policy theorem.

* [ ] **M6.3 · Build the package composer and contained object router**
  * **Split at entry**: the composer emits the finite typed handler and translator graph a booting system needs, and the router's private namespaces, intents, live queries, deterministic translation caching and protocol-bound credential handles are what an application layer needs, which no pre-MVP server does.

  * [ ] **M6.3b · The contained object router**
    * `M6.3b-i` delivers the GC-free C17 contained object router and sealed seven-binding credential handles mirroring `ObjectRouter.v` and `CredentialHandles.v` under ASan/UBSan and compiled mutation controls; `M6.3b-ii` retains R-12-013a/R-12-024b intent/ambiguity resolution, translation caching, hardware sentry sealing, and M5.3/ring target integration.
    * [ ] **M6.3b-ii · Resolve intent vocabulary and integrate object router on target** · 3 h, range 2–4 · I · after the M8a gate
      * **Rescan.** The [host router](components/router/README.md) implements [bounded snapshot handoff](docs/implementation/contracts/service-authoring.md#resuming-a-live-query) independently of intent selection. Repeat `test --only test_router_c`'s direct replay and discontinuity controls on authenticated storage and the installed ring. Prove the cut and handoff agree with committed index state.
      * **Intents/cache predicate blocked:** M6.3a found no closed R-12-013a intent enumeration or R-12-024b ambiguity rule; both decisions remain open register acts before deterministic translation-cache work. **Join:** M5.3d-ii's storage, M6.5b/executable ring service, and hardware CHERI sentries on target.
* [ ] **M6.5 · Port one copy-based and one DMA service through the ring contract**
  * The copy-based service carries the SPSC, notification, and capacity proofs; the DMA service adds extent, cancellation, teardown, and quiescence; together they validate descriptor sizes, completion capacity, and the generated-proof interfaces (R-18-037) before other servers ride the contract.
  * **Split at entry**: a booting system needs one service over the contract, and the DMA half's extent, cancellation, teardown and quiescence proofs are what a second one adds. Neither is grandfathered, which is the milestone's own rule and is unchanged by the split.

  * [ ] **M6.5b · The DMA service**
    * `M6.5b-i` completes the GC-free C17 DMA ring service bound to `ring_dma` in `interfaces/ring-reference.json` with Rocq `RingDma` comparison, ASan/UBSan checks, and compiled mutation kills; `M6.5b-ii` retains the separately contracted second bus initiator / DMA engine for machine-transfer, capability-tag clearing, and quiescence fail-stop verification.
    * [ ] **M6.5b-ii · Verify DMA ring service on modeled/RTL second bus initiator** · 4 h, range 3–5 · I · after the M8a gate
      * Vary [failure reports and DMA progress independently](docs/implementation/contracts/service-authoring.md#typed-dma-reply-pilot) through restart and reuse.
      * **Machine gap:** R-12-100 requires presenting capabilities at every fabric access (`R-12-009`, `R-15-206`), clearing covered granule tags on non-capability writes (`R-15-183`), and fail-stopping on missed DMA quiescence bounds; the one-hart model has no second initiator (`sys/platform.sail`). R-12-101's `poll_status` cadence also retains its open register gap.
      * **Execute** U-11's [device handoff cases](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/language/systems-profile.md#device-ownership-across-a-foreign-boundary) through the [typed DMA replies](docs/implementation/contracts/service-authoring.md#typed-dma-reply-pilot). Bind completion to the full ticket, including submission identity within a generation. Race cancellation with completion and inject a late completion after slot reuse. Refuse publication ahead of payload visibility and reuse while the device can still write. Check these cases on the second initiator with actual tag effects and the quiescence deadline.
* [ ] **M6.6 · Inference-server session-open ceiling**
  * `M6.6-i` completes the canonical shape descriptor codec and seven-term session-open ceiling in GC-free C17 under ASan/UBSan, differential oracle, and mutation controls; `M6.6-ii` retains Narcissus/parser correspondence, target compilation, and full inference-server integration.
  * [ ] **M6.6-ii · Connect Narcissus shape parser and executable inference server on target** · 6 h, range 4–8 · I · after the M8a gate
    * **Join:** verified Narcissus/parser correspondence (`R-05-051a`), `M6.7-ii`/`M6.8-ii`, and target execution of the optional `R-12-085` server kernels.
* [ ] **M6.7 · Expert-residency declaration and admission arithmetic**
  * `M6.7-i` completes finite expert-residency checks, fixed `top_k` validation, uniform work accounting, and storage-boundary refusal in GC-free C17; `M6.7-ii` retains concrete residency/capacity inputs, qualified kernel WCET, and target correspondence.
  * [ ] **M6.7-ii · Bind expert-residency admission to concrete residency and kernel WCET** · 2.5 h, range 1.5–3.5 · I · Parallel with M6.6 · after the M8a gate
    * **Join:** concrete residency/capacity inputs, qualified uniform kernel work/WCET, placement, and target correspondence (`Q4b`).
* [ ] **M6.8 · Bank grant and admitted token rate**
  * `M6.8-i` completes exact integer bank-grant token-rate derivation for both KV placements and ensemble minimum-rate bounds in GC-free C17; `M6.8-ii` retains DSE bank grants, qualified KV placement, and timed target kernel comparisons (`Q4b`).
  * [ ] **M6.8-ii · Instantiate bank-grant rate admission with DSE supply and target measurements** · 2.5 h, range 1.5–3.5 · I · Parallel with M6.6 · after the M8a gate
    * **Join:** DSE supply (`R-15-247p`), qualified KV placement (`R-08-012a`) and [Q4b's complete per-phase traffic and timing](docs/performance/intermediate-placement.md#optional-inference). Check transfers outside M6.8-i's weight and KV terms against the remaining service in each grant.

* [ ] **M6.9 · Realize and prove attested TLS sessions**
  * Q22c qualifies one symbolic TLS application binding. Its protocol realization, theorem and implementation connection remain separate outputs; none joins the M8a executable roster. The ranges below are conditional engineering allowances, not measurements or estimates for an entire TLS stack. [The unassigned proof map](docs/assurance/unassigned-proof-map.md)'s U-20 qualifies the missing admitted TLS or cryptographic foundation before dependent implementation opens, and the TLS implementation's language route is a register or plan act it records outside its priced total.
  * [ ] **M6.9a · Realize the attested TLS application protocol**
    * `M6.9a-i` delivers the bounded GC-free C17 canonical wire codecs, protected local broker issuance seam, and single-attempt appraiser state machine (`components/attested-tls/`) under ASan/UBSan and compiled mutation controls; `M6.9a-ii` retains admitted TLS 1.3 stack selection, protected traffic-key custody, and purecap target integration.
    * [ ] **M6.9a-ii · Integrate admitted TLS 1.3 stack and protected custody on purecap target** · 12 h, range 8–16 · X · after the M8a gate
      * **Start:** landed `M6.9a-i` (`components/attested-tls/`), [the bounded source-object-fetch protocol](docs/implementation/attested-tls-protocol.md), Q22c's binding, M6.3b's credential-handle interface, and an identified, license-reviewed, admitted TLS 1.3 stack with the protected completed-handshake/exporter interface.
      * **Owns:** live TLS 1.3 handshake/exporter custody integration, real protected context ownership, and purecap target execution for the object-fetch service.
      * **Check:** software-only and origin-scoped unit policies hold on real TLS contexts, refusing resumption/early-data/replay/parallel-session substitution without a weaker fallback. **Join:** the admitted TLS implementation, protected context/credential services, and M6.9b's implementation-to-model connection.
  * [ ] **M6.9b · Connect session context and key custody to the implementation**
    * `M6.9b-i` proves concrete protected-context/credential-handle abstraction and forward simulation to `AttestedSession` in [AttestedCustodyBridge.v](proofs/AttestedCustodyBridge.v) and delivers the bounded GC-free C17 session-custody vault (`components/session-custody/`) linking `components/attested-tls/` under ASan/UBSan and compiled mutation controls; `M6.9b-ii` retains admitted TLS 1.3 stack handshake/exporter wiring, live credential-service custody, and purecap target verification.
    * [ ] **M6.9b-ii · Connect session context and key custody to live admitted TLS 1.3 stack** · 12 h, range 8–16 · X · after the M8a gate
      * **Start:** landed `M6.9b-i` (`AttestedCustodyBridge.v`, `components/session-custody/`), the reviewed context/credential interface and M6.9c-i's accepted model. Start the concrete bridge on M6.9a's actual exchange while the U-20 owner qualifies the cryptographic foundation for M6.9c-ii. Bind both results to that exchange before acceptance. **Owns:** the connection from live TLS 1.3 serialized messages, handshake completion, exporter provenance, challenge consumption and protected key handles to the model's operations.
      * **Execute:** Trace one session end to end across M6.3b's handle boundary, then expand the generated failure campaign. Keep abstract channel labels separate from the real TLS exporter and binding lifetime; an attacker-controlled public binding value must not reach the trusted quote-issuance operation as authority.
      * **Check:** replayed evidence, parallel-session substitution and a quote from another correctly measured endpoint cannot pass the implemented appraisal unless the theorem's declared endpoint relation permits that relay. Exact source/configuration identity and changed-byte invalidation accompany the checked connection. Key/broker compromise remains in the theorem's explicit scope. **Join:** the selected executable TLS/credential services, M6.9a and M6.9c; no missing primitive, lowering theorem or TLS-stack implementation is absorbed here.
  * [ ] **M6.9c · Prove the attested TLS session binding**
    * `M6.9c-i` completes the multi-session strand/trace model, software and unit-policy multi-session agreement theorems, transparent byte-forwarding relay vs. parallel-session/foreign-unit substitution distinctions, and five-cell adversary compromise matrix in `AttestedSession.v`; `M6.9c-ii` retains `U-20`'s cryptographic proof foundation and `M6.9b`'s concrete implementation connection.
    * [ ] **M6.9c-ii · Connect attested TLS session binding to U-20 cryptographic foundation and M6.9b** · 14 h, range 8–20 · X · hardening workstream, after the M8a gate
      * **Research handoff:** The [crypto handoff](docs/assurance/proof-reuse/crypto.md#research-handoff-for-unfinished-security-proofs) identifies exact hardness, hash and hybrid-combiner premises for the unfinished computational argument. The [protocol handoff](docs/assurance/proof-reuse/protocols.md#research-handoff-for-future-communication-proofs) keeps those distinct from implementation and session binding.
      * **Join:** `U-20` cryptographic/protocol foundation (`docs/assurance/unassigned-proof-map.md`) and `M6.9b` concrete TLS context/custody implementation connection. Missing cryptographic foundations return to `U-20` for separate pricing rather than an enlarged axiom set.

* [ ] **M6.10 · Compose, sign and admit a generation on the device**
  * `M6.10-i` formalizes `R-13-027b` trusted-path mint ordering, `R-11-018` composition-mode entry/exit, `R-13-023b` offline scoped inclusion, `R-13-028` fixed-package reuse, and A/B rollback in [DeviceGeneration.v](proofs/DeviceGeneration.v) and delivers the bounded GC-free C17 generation coordinator (`components/device-generation/`) under ASan/UBSan and compiled mutation controls; `M6.10-ii` retains live M1.10/M6.2a/M6.3a/M5.4 target integration, real consent/crypto-core wiring, and device-level occupancy measurements.
  * M6.10 shares the [pre-M8a authenticated generation contract](#production-admission-foundations) for checked-state restore and publication with M7.1c and M5.4. M6.10-ii consumes that result for the live resident path.
  * [ ] **M6.10-ii · Integrate on-device generation, signing and boot across live M1.10/M5.4 target** · 14 h, range 8–20 · I · after the M8a gate
    * **Start:** landed `M6.10-i` (`DeviceGeneration.v`, `components/device-generation/`), M1.10's admitted toolchain compartments, M6.3a's typed graph, M6.2a's admission path, the [fixed-package contract](docs/implementation/contracts/fixed-packages.md), and M5's transactor/integrity reader. **Owns:** live target package construction for changed packages, unchanged artifact reuse, concrete placement/TAL binding, the roster's slot plan/schedule/wiring/graph, authenticated checked-state reuse, the pack, signature, admission and boot.
    * **Execute:** Reuse the host artifact store, byte-preserving composer and proof-reuse coordinator, with the authenticated transaction from M7.1c/M5.4. Compare the actual roster on host and device object by object. Missing native compiler and checker foundations keep their existing owners.
    * **Host checkpoint:** The fixed-artifact CAS, `composer package-store`/`compose-fixed` commands and trusted-adapter proof-reuse coordinator are implemented. Focused host controls compose one assembled fixture at two layouts and replace one of two packages across simulated reboot while reusing its neighbor's bytes and authenticated local-proof verdict. Exact-image TAL, modular linkage and global checks remain fresh. Native checker consumers, authenticated transaction integration and resident qualification remain open under this item's acceptance predicate.
    * **Realize R-13-027b's mint as a trusted-path operation and prove out its ordering**, the prompt naming the roster and the generation root, the key generated in the crypto core with no export path, and the composer holding no route to either. The adverse cases are the ones worth authoring first: a composer compartment asking for a signature with no consent act, a consent act over a root the composer then changes, and a build that completes while the credential is absent.
    * **Exercise the offline path, because it is the obligation R-18-004e states.** One generation changes a package whose sources the store already holds and one rebuilds the base image to R-13-026's reproducible bytes, both with no network reachable, and R-13-023b's scoped inclusion obligation is what the second must satisfy without one: the locally authored closure carries no publisher, and a fetched object inside it that lacks a logged name stops the install rather than passing under cover of the local build.
    * **Check:** both generations admitted by the ordinary path and booted by the transactor with health-gated rollback intact, the mint reachable only through the consent act, the composition mode entered and left as R-11-018 requires, and the install's proof checking staying inside R-06-015a's declared budget. **Join:** Q26 prices the occupancy and the storage this act needs; Q9 measures its turnaround beside the remote path's.
    * **Done when** the device composes, signs, admits and boots its own generation twice over, once for a package change and once for the base image, with nothing reachable and no artifact another machine produced, and the run records what it occupied rather than only that it finished.

**M6 subtotal:** 649.2 h · 13% · 160.8 h complete · open range 218–759 h.

### M7 · Full emulated system

#### Production admission foundations

The unpriced [copy return-rights trial](docs/implementation/contracts/production-admission.md#return-rights-in-the-copy-export)
applies [Sumatra's resource splitting](docs/assurance/proof-reuse/languages.md#resource-splitting)
to register and spill-slot contexts. Both placements agree on direct calls
and stack bounds. The controls reject duplicate rights and unequal joins
under [TAL-050](docs/languages/typed-assembly-language.md#8-the-formal-core).
[M7.1g](docs/implementation/completion-log.md#m71g-check-copy-service-block-and-register-certificates-from-installed-bytes)
checks the canonical words and register initialization.
[M7.1h](docs/implementation/completion-log.md#m71h-follow-stack-arguments-across-compiled-copy-calls)
checks stack arguments under disjoint external grants. General aliasing,
slot-indexed decoding and the full resource interpretation remain open.

Prepare these scopes in parallel using the [production admission contract](docs/implementation/contracts/production-admission.md). M7.1a/d supply a candidate installed mapping with exact object and wiring identities before the checker verdict. Each owner lands a separate construction estimate at entry once the selected artifact, rule or proof population, reusable implementation and remaining gap are known. The existing M7.1c estimate covers integration and reference comparisons. These construction scopes remain outside the priced total. [Mandatory work](#mandatory-work-outside-the-priced-total)

Use the [copy-service export](docs/implementation/contracts/production-admission.md#first-case-eligibility-and-consumer-disposition)
to identify the proof population for the [offline CIC consumer](docs/implementation/contracts/production-admission.md#offline-cic-consumer).
Composition uses the bounded Gallina PCUIC judgment. Check the real term,
expected proposition, serializer, environment commitment, assumptions and
cumulative resource accounting against M6.2b-0a's interface. Reuse each
checked bridge only where the identities and judgments agree. Price each
missing bridge before construction. The offline path must
supply real checking before M8a without waiting for the resident checker,
M5.4-ii's end-to-end update or M6.10-ii's resident build. Deliver the protected
publication and restore operations below on the early path and reuse them
in those later integrations.

| Scope and owner | Entry evidence and acceptance |
| --- | --- |
| Executable CHERI-TAL profile and checker, R-18-018(b) workstream | Use the [language](docs/languages/typed-assembly-language.md) and the complete emitted instruction population of the first eligible installed member. Identify the canonical term and decoder bindings, full rule table, representation and per-rule evidence. Qualify the independent decode of installed bytes, the checker equivalence under R-06-015d and the profile's soundness under TAL-082 through TAL-085, with the requirement-indexed conformance results. Each admitted member's executable owner supplies its canonical derivation and tier evidence. |
| Post-CompCert validation and artifact records, Q2c artifact-admission workstream | Use [U-26's decision](#u-26), the qualified canonical term and required machine-logic agreement, the actual source closures, and M7.1a/d's exact installed mapping. Deliver the producer and checked refinement records for assembly, linking and image construction under R-05-023 and R-05-023a. Supply each required R-05-026 theorem over the final installed artifact and its exact source closure. Check the kernel terms with the declared assumption sets and refuse changed installed bytes or a term for a different source closure. |
| Artifact-local CIC consumer, M7.1c | Implement and bind the selected composition-time consumer, its committed environment, serialized proof/decoder connection and resource enforcement. Check real correspondence, tier and fresh linkage propositions with their declared assumptions and inhabited hypotheses. Refuse a mismatched proposition or environment, malformed term and exhausted step or working-set budget. Discharge R-06-015d at the shipped checker boundary. M6.2b owns the resident bounded checker foundation and purecap delivery. |
| Installed storage roles, M5.3d and M5.4 with M7.1a/d | From the [storage role boundary](docs/implementation/contracts/production-admission.md#storage-role-decision-still-owed), inventory the complete installed filesystem, integrity reader and A/B transactor, and declare each entry, capability, root, call and proof route. Show the contained filesystem supplies bytes across the declared boundary, the independent reader refuses a corrupted base object before release, and the protected transactor enforces the anti-rollback floor. M5.3d supplies the filesystem and reader, M5.4 the transactor, M7.1a/d the installed mapping, and M7.1c checks their distinct proof evidence. |
| Authenticated checked-state transaction, M7.1c with M5.4 and M6.10 | Bind the current checked-state root to the authenticated booted generation. Stage successor verdicts until package-local verdicts and fresh layout, linkage and global checks pass, then publish the root with the other generation roots via the [reuse contract](docs/implementation/contracts/production-admission.md#fixed-artifacts-and-authenticated-checking-reuse). Demonstrate restore across a boot, unchanged package reuse with fresh layout and generation checking, rejection of a wrong root or forged prior verdicts, and recovery without a reusable successor after an interrupted commit. M5.4 owns protected root publication. M6.10 consumes the transaction on the later resident path. |

The composed stack boots in the spec's [§9](docs/spec.md#9-boot--root-of-trust) order on the **Sail emulator** ([§10](#10-emulating-the-hardware-reference-execution-and-rtl-comparison)). Component proof and oracle checks continue independently. M7.1 owns the composed run and its reproduction; host CI does not replace that guest evidence.
The composed system is also the first artifact able to measure **allocation churn**, so the measurement is booked here: the static-composition low-churn argument and the static-code-overlay deferral both wait on the same measured roster, and the elective applications widen the measurement later rather than gating it.
The same roster carries the ring-parameter measurement: queue depths, batch sizes, notification cadence, and slot budgets are read off the composed system against the [§12](docs/spec.md#12-system-servers-contained-outside-the-tcb) per-operation accounting, so the contract's constants are chosen from a measured roster rather than estimated per service.

* [ ] **M7.1 · Boot the composed stack on the golden emulator**
  * **Executable acceptance for the statement-only roster:** realize M6.1a's supervisor, M6.2a's composition-time admission, M6.3a's composer and M6.5a's copy service. Compare producer decisions and outputs with their references on accepted and refused inputs; emit the actual image, graph and admission record; exercise supervisor start/fault order and copy-service empty/full, wrap, payload transfer and notification boundaries through the target boot/corpus harness. Keep M6.2b's deferred CIC checker outside this roster. Review and price implementation packages at entry if the remaining estimate cannot carry them; a compiled Gallina statement or host-only fixture does not satisfy these clauses.
  * **Partial: the scalar kernel/effects and copy implementation pass final joint validation; the complete roster and its authenticated boot remain open.** [The roster and boot-recipe contract](docs/implementation/contracts/boot-roster.md) names the M8a roster members with kind, boot rank, status, executable owner, reference and handoff; each member retains its recorded implementation status, and the crypto core is an image compartment that storage calls, never code linked into it (R-10-022, R-13-010b). The contract also fixes the image recipe, the boot record, the console and event digests, and an event log computable from RVFI under a stated trap convention. `run.py boot` reads that table and, in the guest, composes a recipe's assembly units at their placements through [asm.py](tools/vos/asm.py) and [image.py](tools/vos/image.py). It refuses missing, statement-only, misplaced and overlapping members, stale inputs and an emulator that does not exit 0, holds a golden-emulator run's digests against the recipe, and carries the roster identity only for a clean full revision. At `249b153c`, `run.py test --only test_boot` passes 14 host cases and 15 with `--slow` in the guest lane; the fifteenth boots [the fixture recipe](tools/boot/fixture-recipe.json) to its recorded console, event and commit-trace digests, with HTIF exit 0, 10 events and 51 `I` records. At `576da6df`, a scratch campaign on the same emulator refused a stale component, a missing member, an event-digest mismatch, a changed image against an old expectation and a run cut off before its exit beside a passing control, and `run.py model corpus` stayed 27 of 27 against the manifest's digests. The three fixture units are not roster members, and neither they nor a compiled Gallina statement satisfies an acceptance clause. **Rerun reading, adopted at entry:** a rerun is `run.py boot run` against the recipe's recorded digests, a clause of M7.1a rather than a separately priced build. **Re-priced at entry** into M7.1a through M7.1f below, the remaining estimate being unable to carry the roster's executable products. M7.1f supplies the executable SLH-DSA and ML-DSA verifiers for M3.5. R2 owns the [RTL interrupt convention for event-log comparison](docs/implementation/contracts/boot-roster.md#6-the-run-the-event-log-and-the-digests). **Owed:** executable products for every roster member, the admission record and its binding, the RoT-driven stage through M3.5's harness, the composed image's expected digests, its boot measurement against S4's projection, and its reproduction.
  * **Execute:** Assign every statement-only roster member an executable owner before composition. Prepare the boot harness while components develop, integrate one handoff at a time, and return local defects to producers. Publish one image/recipe/digest record for R3, the roster measurements and Q10.
  * **Dispatch. Start:** review the executable roster, entry points, image recipe and expected event digest while the component lanes run. **Owns:** composition and the end-to-end boot harness, including the executable realization of any roster member that exists only as a Gallina statement. Assign that lowering explicitly within this item at entry, or re-price children; do not treat a landed statement as running code. **Check:** the composed boot and corpus acceptance, with component-local failures returned to their owners. **Join:** M3.5's boot chain, M4.4a and M4.4b-i's accepted scalar kernel/effects, M5.3's storage and the executable supervision, composition-time admission and copy-service path. The broader M4.4b-ii/b-iii duties retain their later joins. M7.2 and M7.3 may prepare instrumentation now and measure independently against the same accepted roster revision; M8a waits for both.
  * **Rerun scope:** the retired second software executor leaves one boot target. S14 declined an unattended runner. The adopted entry reading includes reproduction by `run.py boot run` in M7.1a's existing acceptance; a separate build would require repricing.
  * **Hand off the C baseline** to the [independent copy-service trial](#independent-copy-service-baseline). Reuse M7.1a/d's complete installed export and M7.1c's checked records. Preserve the source, proof, review and repair costs. Match the scalar ABI, caller, atomic and notification adapters for the serialized comparison. Keep a separate source closure, derivation and admission verdict for each candidate. The trial adds no roster member or prerequisite to M8a.
  * [M7.1i](docs/implementation/completion-log.md#m71i-check-instruction-and-frame-bounds-across-the-compiled-copy-loops) checks conditional instruction costs and peak stack on both compiled copies.
  * [M7.1j](docs/implementation/completion-log.md#m71j-bind-and-replay-a-canonical-copy-certificate-on-the-signed-installation) replays a detached certificate against the signed development installation.
  * [M7.1k](docs/implementation/completion-log.md#m71k-bind-checked-packages-to-the-generation-across-reboot-and-native-slot-changes) binds persisted checked packages to signed native commit and fallback.
  * [M7.1l](docs/implementation/completion-log.md#m71l-check-payload-flow-and-memory-effects-in-installed-copy-calls) tracks an arbitrary byte through the installed copy calls and checks their ordered memory effects.
  * [M7.1m](docs/implementation/completion-log.md#m71m-infer-private-frame-counters-from-compiled-copy-loops) derives bounds for private frame counters from decoded instructions and rejects conflicting writes.
  * [M7.1n](docs/implementation/completion-log.md#m71n-check-capability-origins-and-payload-use-across-copy-branches) checks the origins of external accesses and the uses of arbitrary payload bytes at both placements and on the signed copy.
  * [M7.1o](docs/implementation/completion-log.md#m71o-replay-copy-argument-states-without-a-fixed-point-search) checks supplied argument facts once per block and call stack, including every back edge.
  * [ ] **M7.1a · Compose and boot the roster through the harness**
    * [M7.1a-iii](docs/implementation/completion-log.md#m71a-iii-qualify-the-staged-signed-fixture-handoff) accepts observed-byte transport across the qualified signed fixture chain and the bounded stage refusals.
    * [M7.1a-iv](docs/implementation/completion-log.md#m71a-iv-clear-the-standalone-copy-caller-on-a-terminal-service-fault) accepts standalone terminal cleanup after a synchronous service fault on the retained Sail path.
    * [M7.1a-v](docs/implementation/completion-log.md#m71a-v-replay-the-qualified-copy-fixture-on-current-sail) checks both private-caller placements and all terminal controls on a source-bound simulator.
    * [M7.1a-vi](docs/implementation/completion-log.md#m71a-vi-exercise-protected-copy-calls-from-an-unprivileged-client) checks calls through a depth-one switcher, cleanup and rejection of invalid transfers at both physical placements.
    * [ ] **M7.1a-ii · Authenticate and replay the complete roster** · 9.5 h, range 7–12 · I
      * The [single-image scalar replay](tools/composer/README.md#single-image-scalar-replay) reached all six member roles in rank order and reproduced console, event and commit digests with HTIF 0. M-mode independently verified the same signed payload in an untraced run and refused altered signature and snapshot inputs. The [signed scalar handoff](components/supervisor/README.md#signed-scalar-image-handoff) uses a development public key and broad reset authorities. The measured RoT chain, actual descriptor and root distribution, installed storage, production admission and the final boot and corpus verdict remain open.
      * The [protected roster entry](tools/composer/README.md#copy-service-roster-entry) ran at both placements on Sail. The depth-one switcher entered the initializer, submitted and consumed a request and restored the client. Redirecting entry into the guard trapped. The other members in the physical composition check still use comparison products.
      * The [standalone handoff](docs/implementation/contracts/boot-roster.md#private-caller-frame-in-the-standalone-copy-handoff) isolates the caller's HTIF grant behind a private frame and clears a separate service stack on both sides of every normal call. Both placements replayed on Sail. Attempts to read or overwrite the private grant through the service stack or to read MTDC trapped before the attempted effect. The [protected fixture](tools/composer/README.md#protected-copy-installation) checks a fresh lowering, a single activation frame and explicit phase and edge guards. The complete roster still needs the installed kernel, real descriptor and grant wiring, cleanup across reuse and authenticated replay.
      * **Remaining estimate basis:** 2.5–4.5 h for real installed member products, wiring and the production recipe, 3–5 h for the remaining authenticated target campaign and complete trace observations, and 1.5–2.5 h for roster digest capture, boot measurement, replay and corpus disposition using the [copy replay](tools/composer/README.md#current-copy-handoff). Producer repairs retain their component owners.
      * [The composed boot harness](docs/implementation/contracts/boot-roster.md#6-the-run-the-event-log-and-the-digests) launches the bound configuration and ELF bytes and checks issued words against executable physical loads, commit record syntax, consecutive instruction order and verdict placement before accepting or refreshing digests. Focused controls preserve reviewed expectations on refusal. The tracked Sail fixture reproduces its HTIF, console, event and trace expectations. Qualified producers, authenticated handoff and full-roster execution remain required.
      * The qualified standalone copy package activates at two fixed placements and reproduces both trace digests on the source-matched Sail model. Both runs observe the three service calls and the fixture's bounded grants and return HTIF 0. The production roster still needs its authenticated activation and authority bindings. [Qualified copy activation replay](docs/implementation/retained-evidence/m71a-qualified-copy-activation-20261204/manifest.json), SHA256 `a5c3798cc9ce8574e675077013b9047e0893bee880cdb2a3b2553ab04ed504de`.
      * **Shared boot-observer checkpoint:** [The scalar target campaign](components/supervisor/README.md#shared-boot-observations-for-the-scalar-join) streams each prepared image through the existing boot observer, retains console/event/trace identities and process/timeout findings, and combines them with the lifecycle verdict. Host scripted-process controls check entry order, complete trace delivery and refusals, and [the Q39-qualified scalar-join bundle](docs/implementation/retained-evidence/m71b-qualified-scalar-join-20261203/manifest.json) (SHA-256 `728234a19e213a63131c4701db407686183ed891f1789d9b50de26f676ba3d6a`) passes all four joined Sail cases with empty `findings`. Authenticated handoff, storage/crypto and full-roster boot remain open.
      * **Start:** M7.1a-i's fixed-package observer, [the roster and boot-recipe contract](docs/implementation/contracts/boot-roster.md) and `run.py boot`. **Owns:** the recipe of the real roster, its composition and boot, the expected digests, the boot measurement and the rerun. **Check:** `run.py boot run` over a recipe composing every image member, the crypto-core compartment included, with first entries in rank order and HTIF exit 0, then corpus acceptance. **Join:** M3.5's handoff and RoT stage, M4.4a and M4.4b-i, M5.3d's storage and crypto-core compartment, and M7.1b through M7.1f.
      * Reuse [M4.4b-i's accepted scalar integration](docs/implementation/completion-log.md#m44b-i-bind-scalar-restart-and-service-effects) as the first target checkpoint before widening to the authenticated roster.
  * [ ] **M7.1b · Realize the executable supervisor**
    * [M7.1b-i](docs/implementation/completion-log.md#m71b-i-qualify-the-generated-manifest-on-the-scalar-target) accepts the generated-manifest supervisor and copy-service controls on the bounded scalar target. M7.1b-ii owns the authenticated installed manifest and complete roster observations.
    * [SupervisionTree.v](proofs/SupervisionTree.v) owns the lifecycle reference. Use the existing GC-free C producer unless a recorded route decision selects the final Vélus product. Share the manifest, effects ABI and lifecycle cases with M6.1b, which owns the Lustre producer and R-12-002.
    * [ ] **M7.1b-ii · Authenticate supervisor handoff and verify full-roster lifecycle**
      * [M7.1b-ii-a](docs/implementation/completion-log.md#m71b-ii-a-bind-the-checked-manifest-reader-to-the-scalar-image-execution-path) accepts the checked physical manifest binding before scalar target launch; authenticated full-roster lifecycle remains open.
      * [M7.1b-ii-c](docs/implementation/completion-log.md#m71b-ii-c-recover-a-native-client-across-interrupted-copy-publication) joins kernel and supervisor restart to the interrupted client and an unaffected peer on the native executive.
      * [M7.1b-ii-d](docs/implementation/completion-log.md#m71b-ii-d-check-timer-visits-during-copy-recovery) checks empty and published queue states across timer interrupts and exact restoration on the scalar target.
      * [M7.1b-ii-e](docs/implementation/completion-log.md#m71b-ii-e-observe-copy-recovery-from-a-separate-target-client) checks retirement, delayed reply refusal and exactly one fresh delivery in a separate target client.
      * [ ] **M7.1b-ii-b · Authenticate and verify the complete installed supervisor lifecycle** · 2.1 h, range 1.2–3 · I
        * The [single-image replay](tools/composer/README.md#single-image-scalar-replay) ran the compiled kernel consumer and non-ASR supervisor against the installed policy. The timer-driven start, retirement and restart completed before the storage and copy workloads. [Signed scalar image controls](components/supervisor/README.md#signed-scalar-image-handoff) cover changed installed bytes and the manifest store trap. Actual service fault delivery and recovery across the complete roster remain open.
        * The [installed scalar manifest](components/supervisor/README.md#interrupted-copy-with-the-installed-scalar-manifest) governed recovery from a fault after request 7 published and before notification. The kernel retired the grants, cleared 524,288 bytes and acknowledged epoch two. Only the fresh publication signaled and delivered byte 124. Explicit reset and colocated endpoints leave independent submission, delayed replies across the full roster, peer behavior and elapsed deadlines open.
        * **Start:** M7.1b-ii-a and the parent's inputs. **Owns:** remaining authenticated boot and full-roster lifecycle. **Check:** the complete parent predicate below. **Join:** the parent's real composition and target dependencies.
        * Observe [copy recovery across publication](docs/implementation/contracts/supervisor-context.md#copy-service-recovery-across-publication) from the affected client and an unaffected peer. Require the exact interrupted outcome and a single fresh delivery despite reuse of the request number and a delayed old reply. The [native cuts](components/copy-service/README.md#interrupted-publication) cover the ring at every wire position with quiescence and generation supplied by the fixture. The [native restart](components/supervisor/README.md#native-recovery-during-copy-publication) checks client outcomes and peer releases under serial cuts. Repeat on the installed roster with actual fault delivery, holder observations and elapsed release times.
      * The [image-manifest target](components/supervisor/README.md#read-only-manifest-in-the-target-image) places the checked manifest in one read-only ELF load. The kernel and supervisor consumed it through the scalar lifecycle on Sail. A store through the supervisor's manifest capability trapped before changing any byte. Authenticated boot and full-roster execution remain open.
      * The [installed-manifest reader](components/supervisor/README.md#read-only-manifest-in-the-target-image) checks the projection's exact layout and zero padding at a declared physical ELF reservation, read-only load and image identity. Three focused cases pass. The real composition reservation, authenticated boot handoff and full-roster lifecycle remain required.
      * **Start:** M7.1b-i's accepted scalar checkpoint, M6.1b-i's route decision, the [supervisor context-slot contract](docs/implementation/contracts/supervisor-context.md) and the [production projection contract](docs/implementation/contracts/boot-roster.md#production-composition-input-and-projections).
      * **Owns:** authenticated manifest admission and boot handoff to the installed supervisor, manifest-order bring-up, detection, restart with backoff and current-epoch re-grant through the complete roster. M7.1d supplies the immutable manifest from the typed composition input. M4.4b-i supplies serialized snapshots, trusted lifecycle effects and completion bindings.
      * **Check:** the installed manifest matches the checked projection. Accepted and refused lifecycle decisions agree with the Gallina reference on the existing generated cases through M1.2f's component loop for the selected route. Observe actual first starts, faults, completions and restart order through `run.py boot run`, with manifest validation, current-epoch grants, bounded clearing and fixed successor release under the context-slot contract. Replay affected target cases when their inputs change.
      * **Join:** M3.5b's authenticated handoff, M4.4a/M4.4b-i's actual effects and M7.1a-ii's full-roster capture with the qualified compiler. Reuse bounded evidence while its inputs match. Reprice missing interfaces or failed joins before further implementation.
  * [ ] **M7.1c · Realize composition-time admission for the roster** · 10 h, range 6–14 · I
    * **Foundation tooling checkpoints.** [Storage role assignments](tools/vos/storage_role_split.py) use a [closed schema](tools/admission/storage-role-split.json). The [checked-state transaction](tools/vos/checked_state_tx.py) exercises interrupted commit, reboot recovery and unchanged-package reuse. The [copy preflight](tools/vos/tal_copy_checker.py) checks direct edges and canonical returns across the installed code including private routines. Its [focused controls](tools/tests/test_tal_copy_checker.py) cover fallthrough, indirect transfers and a loop back to an entry after a call clobbers an argument. Soundness proofs, U-26-ii, the CIC consumer and production admission remain open.
    * **Production authoring prerequisites.** The [foundation scopes](#production-admission-foundations) precede the first executable admission case. Use the complete first-case acceptance and refusal criteria before expanding to all installed members. [Admission contract](docs/implementation/contracts/production-admission.md#first-executable-case-and-acceptance)
    * [The production refusal replay](docs/implementation/contracts/production-admission.md#production-proof-route-record) names installed-image mapping, TAL, source-correspondence and CIC prerequisites for checker-admitted members and retains authenticated current state and successor publication as generation obligations. [Package checking and reuse](docs/implementation/contracts/production-admission.md#fixed-artifacts-and-authenticated-checking-reuse) recheck each request at package and TAL/layout boundaries and the full roster before linkage and generation checks. Focused controls refuse input drift before the next affected checker and preserve unchanged reuse. The actual consumers and installed-artifact evidence remain open.
    * **Refusal publication and storage-role checkpoint:** [The production refusal record](docs/implementation/contracts/production-admission.md#production-proof-route-record) names the missing installed filesystem, protected integrity-reader and A/B-transactor boundaries and checks route and blocker citations against the exact bound register. Construction and publication re-resolve declared inputs and check their bytes. Publication also checks the pending bytes against the canonical refusal before replacement. Independent Windows controls at `976dc8cc` pass for inactive citations, short writes and same-length substitutions. The declared-path control verifies that a changed target preserves the prior record. Actual installed boundaries and the proof-consumer and current-state joins remain open.
    * **Proof-route refusal checkpoint:** [The version-2 record](docs/implementation/contracts/production-admission.md#production-proof-route-record) binds the authored register-backed policy and complete runtime census. [The contained supervisor decision](docs/implementation/contracts/production-admission.md#contained-supervisor-and-trusted-lifecycle-split) assigns its request publisher the checker-admitted route, retaining privileged lifecycle effects in the kernel's release route; the copy service remains checker-admitted. Storage's actual protected integrity-reader/transactor and filesystem split remains unresolved. Focused policy, replay, substitution, drift and alias controls pass, including refusal of a forged supervisor-to-kernel release classification; no route accepts a generation. Actual release proofs, the storage role split, standalone installed products, TAL/CIC/correspondence consumers, authenticated current state and final-image acceptance remain open.
    * **Production prerequisite contract:** [The first-case disposition](docs/implementation/contracts/production-admission.md#first-case-eligibility-and-consumer-disposition) assigns qualified standalone copy-service production, installed activation and capability wiring, and the missing admission consumers to their owners. R-05-091 places bootstrap/M-mode firmware in the release route. The first eligible real-member acceptance/refusal case precedes expansion. Missing foundations retain their own pricing boundaries.
    * **Production refusal-record join:** [The production input consumer](tools/vos/admission_production.py) replays the composer build record and joins the exact regenerated request, runtime artifacts, image, graph, declared tiers and derivation sources. Its bound refusal records retain each member's missing evidence and owner; replay refuses changed inputs or substituted verdicts. Source identity supplies no checked proof term. The production derivation checker, refinement and accepted executable roster remain open.
    * **Composition input:** consume the request skeleton projected from M7.1d's typed input, then check real derivations against the final M7.1a image and graph. Generated references never count as derivations; identity substitution, stale output and any refused member still refuse the whole generation.
    * **Reference implementation checkpoint:** [The offline checker](tools/admission/README.md) executes `AdmissionPath.v`'s metadata decisions over the contract's runtime roster, compares generated accepted/refused cases with the Gallina definition, and refuses the whole generation on a failed member. Version 2 boot recipes bind the record to the actual image and graph and replay it before running. Every record remains fixture-reference evidence with production admission false; real checked derivations and production refinement remain open.
    * **Start:** [AdmissionPath.v](proofs/AdmissionPath.v)'s tiers, facet routing and phase order over the contract's roster, plus the scoped production foundations. **Owns:** the executable composition-time checker, the admission record bound to the image digest, and generated accepted and refused comparisons with the reference. **Check:** decisions agree, a refused member costs the whole generation, and the harness refuses a record whose image digest differs. **Join:** M7.1d's graph and the real members' derivation records. The language and trust placement is an entry decision; M6.2b stays outside the roster.
  * [ ] **M7.1d · Realize the package composer and its typed graph**
    * [M7.1d-i](docs/implementation/completion-log.md#m71d-i-emit-the-scalar-package-graph-and-qualified-standalone-copy-product) accepts source-owned scalar graph generation and the qualified standalone copy-service product.
    * [The retained copy-service exporter](tools/composer/README.md#retained-copy-service-development-bytes) binds the complete reassembled RX code, exact public ABI addresses and declared public entry to the named copy-service member in two composed development ELFs. Both Sail layouts reproduce the retained image and trace fingerprints. Focused controls refuse additional load regions, a private entry, substituted bytes, changed ABI addresses and a translated image without placement replay. Qualified production, installed activation and capability wiring, final-roster image binding, correspondence and production admission remain open.
    * **Complete retained firmware export:** [The bounded M-mode exporter](docs/implementation/contracts/production-admission.md#complete-retained-m-mode-export-checkpoint) reconstructs the complete real retained firmware stage, checks exact signed-payload equality and publishes its raw text, initializer, gap, slot tag and external stack inventory. The existing harness loads that whole window as writable and executable, which the report preserves as an unresolved installed-object permission mapping. Focused payload, placement, permission, drift and output-alias controls pass. This is boot/release byte inventory under R-05-091, not a checker-admitted member. Qualified producer, actual installed mapping, wiring and final-image acceptance remain open.
    * **Installed-authority boundary:** [The source-backed mapping review](docs/implementation/contracts/fixed-packages.md#retained-boot-firmware-and-installed-authority) distinguishes ELF segment metadata from configured physical permissions and live capability authority. The retained entry keeps its broad bootstrap store root until kernel handoff; segment splitting cannot establish installed immutability. Existing boot proofs retain root-distribution discharge, while ordinary member exports, installed wiring and the real final-image join remain open. No firmware rewrite or new mapping implementation is accepted.
    * **Fixed-package image checkpoint:** [The fixed image reader](tools/composer/README.md#fixed-native-packages) and `composer check-fixed` share exact stored-object, layout, permission and selected-entry validation with composition, and bind the emulator's actual `tohost` symbol to one immutable initializer export. `compose-fixed` verifies staged ELF bytes and rechecks its recipe, store and output before replacement. Focused host controls preserve the prior image after short writes, substitutions, input drift and output aliases. Real roster products, qualified compiler capture and production admission remain open.
    * **Checkpoint scope:** all host controls below leave real package/image integration and independent production admission open; they establish no atomic filesystem snapshot.
    * **Produced package import:** [The explicit producer-image handoff](docs/implementation/contracts/fixed-packages.md#artifact-identity-and-construction) checks complete ELF load bytes, permissions, entry and declared exports against the package before immutable publication. Request, transported objects and producer bytes are rechecked under the store lock, before a new artifact root and on retained hits. Independent substitution, drift and translated-layout controls pass; imported proof objects remain untrusted data. Real roster exports, qualified producers, correspondence and production admission remain open.
    * **Retained boot-producer binding:** [The staged-boot adapter](tools/composer/README.md#retained-boot-producer-adapter) validates the actual retained firmware and signature population and binds its exact manifests, streams and sources into a composition candidate. Its stage-aware product catalog replays selected retained units against their declared artifact slots and actual consumer files, with substitution and final-binding drift refusals. It preserves historical compiler provenance, partial roster status and unresolved placements, handler graph and derivations; neither candidate nor catalog supplies final target or production-admission acceptance. Original retained inputs stay unchanged.
    * **ELF graph binding:** Build-record construction and validation compare the canonical production graph with the final ELF's allocated read-only, non-executable `.handler_graph` section and its physical load bytes at the declared reservation. Substituted section or segment bytes, competing loads and zero-fill overwrites refuse. Source-bound projections include the image reader. Real handlers, target products and independent admission remain open.
    * **Physical artifact controls:** Build records refuse runtime slots backed by one hardlinked file at their initial and final binding checks, and publication refuses outputs hardlinked to consumed inputs or products before overwriting bytes. Distinct products with equal bytes remain accepted.
    * **Projection publication controls:** Every destination is checked before any projection write. Escaping destinations, input aliases and shared output files refuse while preserving existing bytes; valid regeneration remains supported. These host checks supply no atomic filesystem snapshot.
    * **Build-record commands:** [The composer](tools/composer/README.md#placement-and-build-bindings) binds published projections, runtime artifacts, graph bytes and the final image. Publication revalidates those inputs, the artifact path map and the pending record before replacing it. Focused controls preserve the previous record after input drift or a short write. Actual descriptors, target products and independent production admission remain open.
    * **Produced artifact publication controls:** Build-record construction and validation recheck every runtime artifact and the final image after declared-source binding. Byte substitutions after the initial checks receive a named stale-source refusal; unchanged distinct files remain accepted, including matching payloads. The host recheck establishes no atomic filesystem snapshot.
    * **Roster snapshot controls:** Membership, ranks and executable status use one exact parsed roster snapshot through projections and build records. Rank or status substitutions before either publication boundary receive a stale-source refusal; unchanged and differently formatted valid rosters bind their own exact bytes.
    * **Declared source publication controls:** Projection and build bindings recheck declared member, producer, descriptor and derivation source bytes at their publication boundary. Substitutions after initial validation or descriptor expansion receive a named stale-source refusal; unchanged source identities and projection bytes remain accepted.
    * **Configuration snapshot controls:** Placement checks parse the exact bytes matching the declared configuration digest. Valid memory-map substitutions after an earlier binding read and later drift before projection/build binding receive a named stale-source refusal. Unchanged and differently formatted bound configurations remain accepted.
    * **Composition snapshot controls:** Projections and build records bind the exact composition bytes parsed and validated, including JSON formatting. Valid substitutions between parsing and binding receive a named stale-source refusal; independent policy/relation expectations, unchanged inputs and differently formatted valid inputs pass.
    * **Descriptor snapshot controls:** Each descriptor is parsed from the exact byte snapshot checked against its declared source digest. A valid substitution after an earlier binding read receives a named stale-source refusal; unchanged inputs remain accepted.
    * **Build-record refusal controls:** Build-record roots require the closed field set before any binding access; malformed containers and missing or extra root fields receive named refusals. Artifact maps and runtime/image source references require closed object shapes and string path/digest fields before their byte binding. Malformed containers, missing or extra reference fields and non-string fields receive named refusals; valid distinct files remain supported even when their bytes match.
    * **Partial-graph controls:** Present descriptors refuse known edge defects against their own manifest, full roster indices and declared graph constraints before unresolved peers withhold graph output. Absent graph choices remain unresolved.
    * **Integer input controls:** Production composition refuses floating substitutes for the schema version and every schema-declared integer field, including nested policy/graph arrays and optional admission/placement fields. Exact integer limits and unresolved target slots remain accepted; manifest projection preserves integer C literals.
    * **Production-input checkpoint:** [The shared composition input and projections](docs/implementation/contracts/boot-roster.md#production-composition-input-and-projections) now have a closed schema, real-roster declaration and source/producer-bound generator for the immutable manifest, typed graph input, recipe members and admission skeleton. Independent membership, startup/storage-to-crypto, stale-binding and substitution controls pass; artifact substitution checks compare resolved paths so aliases cannot fill separate runtime slots. Build-record validation compares canonical JSON bytes with the regenerated record, refusing boolean/integer/float substitutions at the version and admission fields and malformed record content. K-88 checks regenerated output bytes. Missing target products and descriptors stay explicit, production promotion is refused, and actual manifest/image/admission joins remain open. The existing cell owns this interface work; a larger implementation gap requires repricing before construction.
    * [ ] **M7.1d-ii · Bind the installed roster products and package graph to the final image**
      * [M7.1d-ii-a](docs/implementation/completion-log.md#m71d-ii-a-check-assembly-producer-bytes-against-installed-member-loads) accepts the digest-bound reassembly and installed-byte comparison on the bounded composition fixtures.
      * [M7.1d-ii-c](docs/implementation/completion-log.md#m71d-ii-c-compose-the-assembly-image-with-its-immutable-supervisor-manifest) joins assembly products, graph and immutable manifest in a checked candidate ELF.
      * [M7.1d-ii-d](docs/implementation/completion-log.md#m71d-ii-d-check-the-standalone-copy-installation) checks both standalone copy installations and their terminal controls. The executable roster still needs authenticated switcher wiring.
      * [M7.1d-ii-e](docs/implementation/completion-log.md#m71d-ii-e-reconstruct-the-protected-copy-installation-and-its-import-edges) reconstructs the protected fixture, checks its sealed client imports and matches the service return links to the physical traces.
      * [M7.1d-ii-f](docs/implementation/completion-log.md#m71d-ii-f-check-scalar-grants-and-protected-copy-accesses) checks scalar grant instructions through restart and the protected copy client's and switcher's accesses on retained executions.
      * [M7.1d-ii-g](docs/implementation/completion-log.md#m71d-ii-g-rebuild-the-signed-development-image-and-check-installed-grants) binds the installed scalar kernel and storage grants to the rebuilt development payload.
      * [M7.1d-ii-h](docs/implementation/completion-log.md#m71d-ii-h-export-the-installed-copy-member-and-check-the-protected-callbacks) binds the complete copy member, client grants and storage callbacks to the signed scalar payload.
      * [M7.1d-ii-i](docs/implementation/completion-log.md#m71d-ii-i-export-the-installed-supervisor-and-check-its-authority-and-publications) checks the rebuilt supervisor and the retained lifecycle words.
      * [M7.1d-ii-j](docs/implementation/completion-log.md#m71d-ii-j-export-the-resident-storage-and-crypto-members-of-the-signed-roster) recovers the storage clients, crypto compartment, switcher and both banks from that payload.
      * [M7.1d-ii-k](docs/implementation/completion-log.md#m71d-ii-k-join-the-kernel-and-boot-wrappers-to-the-complete-signed-development-inventory) binds the installed kernel, both boot paths, grants and load inventory to the rebuilt development payload.
      * [M7.1d-ii-l](docs/implementation/completion-log.md#m71d-ii-l-check-the-physical-recipients-of-bounded-development-grants) checks the installed capability stores and distinct recipient slots in the development roster.
      * [M7.1d-ii-m](docs/implementation/completion-log.md#m71d-ii-m-check-kernel-lifecycle-transfers-and-saved-supervisor-slots) checks kernel dispatch paths and supervisor context saves, clears and reloads in the signed adapter.
      * [M7.1d-ii-n](docs/implementation/completion-log.md#m71d-ii-n-track-privileged-roots-across-the-storage-and-copy-handoffs) locates the privileged data root and sentry slots and identifies two incomplete clears.
      * [ ] **M7.1d-ii-b · Bind the actual roster products and final composition handoff** · 1.7 h, range 1.2–2.2 · I
        * Resolve the [privileged handoff findings](docs/implementation/completion-log.md#m71d-ii-n-track-privileged-roots-across-the-storage-and-copy-handoffs) for the retained kernel data root and the storage failure exit. Compare the actual holdings with Q49b-ii’s stopped captures.
        * The [physical candidate](tools/vos/composition_roster_image.py#validate_roster_elf) checks exact loads, entries, grant declarations, policy and computed graph. The [joined development image](tools/composer/README.md#single-image-scalar-replay) also binds the copy service's complete installed code, public ABI and observed sentries. Storage uses adapted imports and an internal crypto function entry. The rebuilt inventory includes the kernel body and checks both boot wrappers against the retained payload. Production descriptors, role wiring, correspondence and generation acceptance remain open.
        * The [copy member producer](tools/composer/README.md#copy-service-roster-entry) binds one physical executable member in a six-slot image, including the leading jump, complete guarded service, ABI addresses and kernel import. [Shared target checks](docs/implementation/contracts/roster-measurement.md#shared-target-evidence) compare the service with both timed layouts and the executed recovery policy with the current projection.
        * **Start:** M7.1d-ii-a for projection preparation. Bind each actual product as M7.1a supplies its real package descriptors and installed layout. **Owns:** the remaining actual product, handler, initializer, authority, image, graph, immutable manifest, boot record and admission-request bindings. **Check:** the parent's installed compositions and actual final byte/derivation predicate. **Join:** M7.1a-ii and M7.1c.
        * Extend the [assembled scalar grant checks](tools/tests/test_supervisor_wiring.py) from the development image to every production member. Require [independent role constraints](docs/assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes) for every initializer, restore and restart path, rebuilt grant controls and witnesses for unused excess authority. Join Q49b's measured states.
      * The [installed-layout observer](tools/composer/README.md#placement-and-build-bindings) reads the checked placement projection and physical ELF loads, attributes exact loaded-byte digests to their reservations and verifies required text, graph, HTIF, permissions and first entry. It checks each qualified member entry and the `tohost` symbol against the corresponding loaded ELF section's address, extent, permissions and bytes. Focused layout controls pass, including unresolved placements, missing or substituted symbols and section/load disagreement. Actual artifact-to-load correspondence, initializer and authority wiring, final image and admission remain open.
      * **Start** with M7.1d-i's source-owned graph and copy product, [HandlerGraph.v](proofs/HandlerGraph.v)'s edge conjuncts and its closure, determinism and recomposition obligations, and the [production projection contract](docs/implementation/contracts/boot-roster.md#production-composition-input-and-projections). **Owns** the real package descriptors and handler choices at the installed boundary, target product and layout bindings, initializer and authority wiring, and the final image, graph, immutable manifest, boot record and admission-request handoff. **Check** the installed accepted and refused compositions against the reference, including spoiled edges and dropped conjuncts, and bind the read-only graph section and physical load bytes by digest. **Join** the roster producers and M7.1a-ii for the actual products and image, and M7.1c for real derivations and production admission. The intent vocabulary and ambiguity discipline remain register gaps. M6.3b owns the router outside the scalar roster.
      * **Estimate basis:** the remaining cell covers real products, descriptors and installed layout plus the final handoff and refusal review after the bounded assembly correspondence check. Missing target products or unresolved derivation inputs retain their component owners.
* [ ] **M7.2 · Measure allocation churn across the composed roster** · 3 h, range 2–4 · I
  * [M7.2a](docs/implementation/completion-log.md#m72a-reconstruct-the-swept-spans-from-the-loaded-image-and-stores) checks the two scalar holder spans against their initial bytes and store histories. The independent roster inventory and installed allocator remain open.
  * [Replay of both retained placements](docs/implementation/contracts/roster-measurement.md#replay-both-measurements-from-the-retained-images) distinguishes eight quarantined bytes from the 16,512-byte sweep. The measured 518 scan ticks and eight bytes meet trial limits at equality. Both placements refuse lower limits. Installed reservations and full teardown coverage remain open.
  * The [timed scalar retirement](docs/implementation/contracts/roster-measurement.md#timed-copy-visits-and-reclamation) swept 16,512 bytes and checked loss of stale tags before reuse of an eight-byte grant at both placements. The privileged caller supplied the holder set and serialized the scans. The [scalar restart](components/supervisor/README.md#interrupted-copy-with-the-installed-scalar-manifest) cleared the distinct persistent copy allocation.
  * [Scalar allocation projection](docs/implementation/contracts/roster-measurement.md#scalar-allocation-capture-projection) independently binds the successful retirement observation and an allocator/sweep ledger, separates the private reset span from the retired extent, and refuses incomplete retirement, identity or timing drift and missing sweep evidence. All 19 focused allocation-churn cases pass. The projection supplies no full-roster completeness or actual allocator producer; those joins remain required.
  * [The scalar retirement observer](docs/implementation/contracts/roster-measurement.md#scalar-retirement-observations) links the request, bitmap transition, exact cleared extent and acknowledgment. The qualified Sail join observes the full private copy allocation reset before both successful and incomplete retirement. Host controls check preservation of prior bitmap bits. The full capture still needs the installed allocator’s quarantine and reuse events, scheduled sweep intervals and actual composition reservations.
  * **Remaining estimate basis:** reuse the implemented host analyzer and its boundary/refusal controls below. Integrate and check complete executable teardown/sweep captures from the accepted roster (1–2 h), then analyze actual reservations, publish the bound report and review its limits (1–2 h). Capture production and completeness remain required; a missing producer interface or failed reservation fit triggers repricing.
  * **Instrumentation checkpoint:** the host analyzer binds the capture to independently supplied identities and reports teardown rates, attributed swept bytes, quarantine peaks and per-period sweep service against declared reservations. Boundary and refusal fixtures pass, including ASCII-safe text diagnostics on narrow Windows output streams; structured output preserves captured identifiers and exact arithmetic. Report encoding is checked before publishing a verdict; an exact aggregate beyond the interpreter's decimal rendering limit returns a diagnostic and preserves input identities without partial measurements. The report locates the earliest positive quarantine maximum and sweep-peak period in absolute capture coordinates, with null locations for zero activity. Teardown and sweep records are attributed to domain buckets once; combined and isolated captures preserve report ordering, exact accounting and limit decisions, with baseline-equivalent diagnostics. Input refusals retain every readable capture and expected-descriptor byte fingerprint in JSON and text; matched identities and measurements follow capture validation. Performance remains unmeasured. Independent tick-counting comparisons cover overlapping domain pools, distinct periods, shifted windows, tied maxima and unordered records; executable capture production and M7.1's accepted roster remain required.
  * **Execute:** Prepare teardown and swept-footprint instrumentation beside M7.1. Analyze the accepted roster independently of M7.3, sharing workload captures where they satisfy both predicates. Collect distinct activity only where required; do not repeat the full boot acceptance for an unchanged capture.
  * **Dispatch. Start:** the [roster measurement contract](docs/implementation/contracts/roster-measurement.md#allocation-churn) fixes the capture boundary and analyzer acceptance. **Owns:** allocation-churn capture analysis and its focused boundary tests. **Check:** `run.py test --only allocation_churn` for host instrumentation, then the measurement below over the accepted capture. **Join:** M7.1's accepted roster, complete producer observations and the composition's actual background and quarantine reservations. Host comparisons alone leave the item open.
  * The kernel-mediated teardown rate and the capability-bearing footprint swept per teardown, read off the composed roster and compared against the background slot class and quarantine pool the composition sized. R-08-008a is what reads the figure: the sweep's economics are booked there as an expectation about that rate, and this is the reading that settles it. Naming the reader adds nothing to the item, the measurement and the roster being the ones it already takes.
* [ ] **M7.3 · Measure ring parameters across the composed roster**
  * [M7.3d](docs/implementation/completion-log.md#m73d-attribute-retired-copy-instructions-to-calls-and-charged-visits) accounts for caller and service instructions within each charge window at both placements.
  * [M7.3c](docs/implementation/completion-log.md#m73c-measure-copy-response-through-the-callers-last-read) checks arming, publication, delivery and the caller's final read at both placements.
  * [M7.3a](docs/implementation/completion-log.md#m73a-measure-isolated-partial-batches-on-the-native-executive) measures partial copy batches through silence and a scheduled drain on the native kernel.
  * [ ] **M7.3b · Measure the installed roster's queue, batch and notification charges** · 3 h, range 2–4 · I
    * The [shared capture check](docs/implementation/contracts/roster-measurement.md#check-captures-from-one-observation-window) checks identity and timing agreement before retaining both independent analyzer verdicts. [Both retained copy placements](docs/implementation/contracts/roster-measurement.md#replay-both-measurements-from-the-retained-images) pass the trial limits. They use a separate workload from the six-member replay.
    * The [timed copy workload](docs/implementation/contracts/roster-measurement.md#timed-copy-visits-and-reclamation) matched 16 requests under both policies at both placements. The single-request policy took 17 visits and batching took four, including one empty visit under each policy. The upper run also filled the queue, refused excess requests and wrapped both indices. The installed schedule and full workload remain open.
    * **Start** with the [ring parameters](docs/implementation/contracts/roster-measurement.md#ring-parameters) and the existing analyzer. **Own** the installed measurement report. **Check** the complete attribution and limits below. **Join** the accepted roster and executable charge producer.
  * The [isolated burst analyzer](docs/implementation/contracts/roster-measurement.md#checking-isolated-bursts) checks captured service and terminal publication against the charged activation and declared bound. Its generated controls and the existing ring measurement tests pass. Exercise [partial batches followed by silence](docs/implementation/contracts/roster-measurement.md#partial-batches-at-the-end-of-a-burst) on the installed schedule with actual credit, priority and request observations.
  * [The scalar ring projection](docs/implementation/contracts/roster-measurement.md#scalar-ring-capture-projection) matches a separate charge record to the exact ELF, trace and ring declaration. It joins charges to observed drain and publication orders and supplies one ring entry for the analyzer. The installed charge producer and the accepted roster's workload remain required.
  * [The scalar copy-ring reader](docs/implementation/contracts/roster-measurement.md#scalar-executable-observations) binds each completed take to its publication and each timed drain to a committed clock read. The installed roster must still supply its schedule, workload boundaries, clock frequency, operation mapping and request charges.
  * **Remaining estimate basis:** reuse the implemented host analyzer and its boundary/refusal controls below. Integrate and check complete executable queue/batch/notification captures from the accepted roster (1–2 h), then analyze the actual declarations, publish the bound report and review its limits (1–2 h). Capture production and completeness remain required; changed admitted constants or a missing producer interface trigger repricing.
  * **Instrumentation checkpoint:** the host analyzer reads limits from the ring declaration and checks captured queue high water, batches, notifications and per-operation charges, including empty-drain overhead. Every selected world and operation bound comes from the exact declaration-byte snapshot whose digest the report records; a transient alternate file read cannot hide or invent limit excess. The reader refuses duplicate declaration fields and negative consumed ring or operation bounds before selecting a budget. Every operation identifier in a consumed declaration world is validated, including unused operations, with positive and malformed-name controls. Text reports escape captured identifiers and refusal details while preserving structured identities and verdicts. Malformed-input reports retain the byte fingerprints collected before refusal and analyzer source hashes, without publishing unvalidated roster identities or partial measurements; positive, duplicate-field, negative-charge, stale-identity and missing-file controls cover JSON and text output. Missing-input refusals fingerprint every readable capture, expected-identity descriptor and ring declaration independently, retaining the first read error and publishing no roster identity or partial accounting. Reports expose the observed interval and unmeasured tail. Independent multi-ring/world comparisons check accounting isolation, declared drain limits and reordered operation records. Report encoding is checked before publishing a verdict; notification totals or exact cadence beyond the interpreter's decimal rendering limit return a diagnostic with input and implementation identities and no partial measurements. Finite host fixtures supply neither the executable producer nor target WCET.
  * **Execute:** Prepare queue, batch and notification accounting beside M7.1. Reuse the accepted roster and compatible captures from M7.2, with a separate ring-analysis owner. Recompose and refresh affected evidence if the measurements change admitted constants.
  * **Measurement reference:** Redox's [ring-buffer project summary](https://www.redox-os.org/news/nlnet-rb-summary/#kernel-and-ipc-optimizations) motivates measuring batching alongside the remaining IPC overhead. Compare batch-size-one and bounded admitted batching for matched operations, payloads, offered load and validation, using the accepted roster and existing capture fields; include service-to-service traffic where that roster supplies it. Read queue high water, activation overhead, notifications and empty drains alongside per-request charges. Retain any independently measured target timing with its provenance in the measurement write-up; `declaration_units` and activation gaps establish neither measured request latency nor target WCET, and the published Redox speedups supply no bound for this machine.
  * **Dispatch. Start:** the [roster measurement contract](docs/implementation/contracts/roster-measurement.md#ring-parameters) and existing ring declaration fix the analyzer's inputs and limits. **Owns:** ring capture analysis and per-operation accounting tests. **Check:** `run.py test --only ring_measurement` for host instrumentation, then the measurement below over the accepted capture. **Join:** M7.1's accepted roster and its executable queue/notification producer. Abstract declaration costs supply no target WCET or progress proof.
  * Queue depths, batch sizes, notification cadence, and slot budgets read off the composed system against the [§12](docs/spec.md#12-system-servers-contained-outside-the-tcb) per-operation accounting.

**M7 subtotal:** 73.1 h · 2% · 43.8 h complete · open range 19.4–39.2 h.

### RTL track

The RTL track, in parallel from the M0 freeze:

* [ ] **R1 · Curate scalar CVA6-CHERI RTL and required platform devices**
  * CVA6-CHERI re-parameterized to the 64+1-bit dialect and curated per the profile and absence contract ([§11](#11-building-an-fpga-from-it-all): MMU deleted, static-only prediction, TSO store buffer), plus the RoT core, tag-carrying interconnect, boot ROM, UART, and block device; absence-contract state enumeration and synthesis-configuration provenance recorded at first elaboration.
  * **Split:** R1b applies the [curation delta](docs/hardware/rtl-reparameterization-delta.md) to the imported core over [R1a's accepted format package](docs/implementation/completion-log.md#r1a-the-capability-formats-algebra-and-the-cross-check-that-decides-it). R1c owns the platform devices. Repricing exceeds the replaced cell: `CLEN = 2 * XLEN` affects 25 `core/` files, and the dominant cache work has no disabling parameter.
  * **Current boundary:** pinned/licence-reviewed upstreams, per-site delta, initial absence evidence and the configuration/format/provenance artifacts in [rtl/](rtl/) are available. Datapath curation—caches, store buffer and devices—remains open.
  * The [pin table](THIRD-PARTY.md#pinned-as-submodules) identifies the scalar core, tag controller, Mocha and RoT references. The [RTL license review](THIRD-PARTY.md#rtl-license-scope) records the Solderpad election and the file-specific terms. These references require no separate provenance fork.
  * The [CHERI source review](docs/implementation/evidence/cheri-source-refresh-20261224.json) selects Mocha `main` and the separate CVA6-CHERI `mocha_0.9.3` branch. The [RC-1 upgrade](#11-building-an-fpga-from-it-all) changes branch, CSR, decoder and RVFI inputs that the [scalar staging contract](docs/hardware/scalar-width-transform-contract.md) binds by content. Moving to that core requires porting the transforms and repeating the scalar checks. The [provenance record](rtl/synthesis-provenance.md#4a-the-tag-fabrics-route-recorded-so-it-is-not-derived-twice) identifies the tag controller selected by the imported datapath.
  * **[Per-site delta](docs/hardware/rtl-reparameterization-delta.md):** format package, external width identity, functional-unit permissions/object types/mode, tag plane and bus user bits; each site is parameter-following, literal, shape change, model rewrite, deletion or absent imported behavior. `CLEN = 2 * XLEN` collapses to `XLEN` across 25 `core/` files, eliminating the sixteen-way upper-half store rotate at `CLEN == XLEN`. Bounds need fresh `cap_common.sail` implementations of `set_cap_reg_bounds`, `encode_bounds`, `decode_bounds`, representable-limit comparison and malformed predicate: the frozen encoding has neither internal-exponent flag nor stolen mantissa bits, and requires five behaviors with no imported counterpart.
  * **The absence-contract evidence is recorded at first elaboration, which is where [§11](#11-building-an-fpga-from-it-all) puts it.** The curated C-class configuration elaborates the CVA6-CHERI top under Verilator 5.032 at **zero errors**, against a baseline of the same tree at its own stock CHERI configuration. **It is not warning-free and never was**: the same invocation emits **272 warnings on the curated arm and 229 on the baseline**, and the figure this item first recorded said zero because `cmd_elaborate` prints the elaborator's output only on a non-zero exit while `-Wno-fatal` keeps warnings out of that exit, so the run measured the absence of output. Two of the 272 are the authored configuration package's own, an `unsigned'()` cast at each of two `bit` fields, which `run.py rtl lint` cannot reach because its set is the sources this repository compiles alone and that package is written against the imported core's own configuration record. Eleven module types disappear and **none appears**: `bht`, `btb` and `ras` (A-04, A-05, A-06), `cva6_mmu`, `cva6_ptw`, `cva6_tlb` and `cva6_shared_tlb` (A-14), `pmp_entry`, `amo_buffer` (A-13), `compressed_decoder`, and `perf_counters`. Cell instances fall from 416 to 271 and declared variables from 5,862 to 5,071. **The synthesis-configuration provenance is not restated here**, R-15-103 asking that it bind a build rather than a reading: it is [the provenance record](rtl/synthesis-provenance.md), one row per claimed absence naming the parameters that remove it, held against both the absence contract and [the configuration package](rtl/vos_c_class_config_pkg.sv) by rule K-76, and re-derived on demand by [`tools/run.py rtl`](tools/vos/cli/rtl.py).
  * **Remaining structures:** A-09/A-10 have no disabling parameter: `cva6_icache`, five write-through data-cache modules and their `prim_ram_1p`, `sram_cache`, `sram` instances survive. A-11's tag cache is in the imported controller, outside this core netlist. Zero `NrPMPEntries` removes `pmp_entry` but leaves `pmp`/`pmp_data_if`; disabling hybrid makes mode behavior unreachable but leaves signals. [Provenance §4](rtl/synthesis-provenance.md#4-what-no-parameter-reaches-and-what-that-costs) owns cache/PMP-shell/mode-signal work; A-11 records its different boundary.
  * **Source boundary:** [rtl/](rtl/) contains authored configuration/format/provenance files under normal LF rules rather than `model/`'s verbatim rule; imported cores remain gitlinks in `upstream/`, with no copied file. [`run.py rtl`](tools/vos/cli/rtl.py) drives the lane using the [pinned Verilator](THIRD-PARTY.md#development-tools-contained-by-use).
  * **Fabric route:** elaborate/differentially test pinned `axi-cheri-tagcontroller` as the route-(b)/(c) functional reference. R-15-092's authored/proven route-(a) capability/tag fabric remains the deferred artifact of record; [§11](#11-building-an-fpga-from-it-all) requires no route-(a) delivery before co-simulation. Evidence-tier bring-up therefore does not discharge authored-block refinement.
  * R1's curation estimates include no Coq/Kami authoring. Closing route-(a) proof remains deferred under [provenance §4a](rtl/synthesis-provenance.md#4a-the-tag-fabrics-route-recorded-so-it-is-not-derived-twice).

  * [ ] **R1b · Curate the scalar datapath: the width collapse, the caches, the store buffer and the prediction rule**
    * [R1b-i](docs/implementation/completion-log.md#r1b-i-check-canonical-scalar-capability-decode) closes the staged capability opcode, bounds and hybrid-state changes. The [register checkpoint](docs/hardware/scalar-width-transform-contract.md#register-and-control-transfer-checkpoint) separates integer and address reads. The [decoder contract](docs/hardware/scalar-width-transform-contract.md#canonical-capability-decode) lists the model operations still refused.
    * [R1b-ii](docs/implementation/completion-log.md#r1b-ii-elaborate-the-cache-free-scalar-port) establishes cache-free elaboration and exercises ordered request handshakes. The [standalone SRAM path](docs/hardware/core-port-contract.md#standalone-scalar-sram-path) separately passed store coalescing, forwarding and mapped revocation at `3fd24eeb8`. Neither bench observes architectural writeback.
    * The [joined trial](docs/hardware/core-port-contract.md#joined-trial-evidence) meets S7's repricing condition. Both the collapsed-width and cache-free arms elaborate. The original 35–70 h range covered multiple delta sections without individual prices. The revised range estimates remaining work directly. After R1b-iv it allows 4–8 h for outstanding decode, live reset, CSR, traps and retirement, 10–20 h for ordered SRAM, completion, tag delivery and writeback, 6–12 h to attach encoded fetch once supplied and 4–8 h for structural and prediction audits. The cell counts establish feasibility only.
    * Ten findings from the initial substitution at `a50d0b4`.
      * F-284 measured nine type-name failures before member checking. The [guarded substitutions](docs/hardware/scalar-width-transform-contract.md#transform-boundary) now elaborate. The original delta mapped only one of these sites.
      * F-285 identified four `cap_tval2_t` declarations and nineteen imported fault constant reads outside the original [functional-unit inventory](docs/hardware/rtl-reparameterization-delta.md#23-permissions-object-type-and-mode-in-the-functional-units). Keep the cause and permission consumers in scope when renewing the pin.
      * F-286 measured the register width falling from 137 to 68 bits. The imported 129-bit form describes memory.
      * F-287 identified three single-sentry consumers. The [staged implementation](docs/hardware/scalar-width-transform-contract.md#seam-4-decisions) distinguishes the two edges.
      * F-288 identified the single-root reader. The split reset grants keep store and execute authority separate.
      * F-289 binds the eleven-bit register and cause payload, checked address setter and load-side null transformation to the [adapter](rtl/vos_cva6_cheri_pkg.sv).
      * F-290 is closed by the [Sail-derived exception declarations](tools/vos/capcauses.py) and K-104 regeneration check.
      * F-291 established that isolated workers can populate the required pins while preserving the gitlinks. Follow the [isolation procedure](tools/README.md#worktree-isolation-during-fan-out).
      * F-292 distinguishes the original Verilator 5.032 XML warning counts of 272 and 229 from lint's 309 and 274. Use each current arm's raw log for its [width inventory](docs/hardware/scalar-width-transform-contract.md#acceptance-evidence).
      * F-293 keeps authored substitutions under [rtl/](rtl/) and any derivative of imported source in its upstream repository.
    * [R1b-iv](docs/implementation/completion-log.md#r1b-iv-separate-scalar-packing-and-permutation-from-crypto-rounds) closes F-471 for the staged decoder and ALU.
    * [R1b-v](docs/implementation/completion-log.md#r1b-v-check-static-predictions-capability-control-and-synchronous-traps) checks canonical prediction and redirect behavior, PCC reads and synchronous traps against Sail.
    * [R1b-vi](docs/implementation/completion-log.md#r1b-vi-check-scheduled-store-retirement-and-live-platform-devices) checks the live core against scheduled SRAM service and device completions.
    * [R1b-vii](docs/implementation/completion-log.md#r1b-vii-deliver-precise-data-access-faults-at-scalar-retirement) checks load and direct store fault delivery and return against Sail.
    * [R1b-viii](docs/implementation/completion-log.md#r1b-viii-check-machine-trap-capabilities-across-authority-changes) checks trap capability access and refetch after a same-address authority change. The staged core closes F-417.
    * [R1b-ix](docs/implementation/completion-log.md#r1b-ix-stop-the-scalar-core-on-late-store-errors-and-nested-faults) checks that late store errors and nested faults stop retirement until reset.
    * [R1b-x](docs/implementation/completion-log.md#r1b-x-deliver-pending-timer-events-after-scalar-trap-return) checks ordered comparator accesses and timer delivery across trap return.
    * [R1b-xi](docs/implementation/completion-log.md#r1b-xi-serve-the-scalar-time-counter-on-the-ordered-bus) checks time-counter reads, writes, expiry and ordering on the pinned AXI path.
    * [R1b-xii](docs/implementation/completion-log.md#r1b-xii-deliver-scalar-timer-events-during-ordinary-execution-and-wait) checks precise timer entry and wakeup against Sail with MIE clear and set.
    * [R1b-xiii](docs/implementation/completion-log.md#r1b-xiii-compare-scalar-machine-csr-effects-and-trap-priority-with-sail) checks machine status, timer and identity register effects through retirement and corrects the order of access faults.
    * [R1b-xiv](docs/implementation/completion-log.md#r1b-xiv-execute-conditional-capability-moves-and-masked-register-clears) checks conditional register writes and both halves of the masked clear against Sail.
    * [ ] **R1b-iii · Join scalar execution to ordered memory and verify retirement and prediction** · 6.6 h, range 4.4–8.8 · X · beside the M8a chain
      * The [live scalar bench](docs/hardware/core-port-contract.md#live-scalar-execution) checks reset grants, canonical fetch, ordered stores, capability loads, mapped revocation and committed destinations on bank and forwarding paths. It uses fixed fabric permissions and controlled service delays.
      * **Start** with the [core-port contract](docs/hardware/core-port-contract.md#what-stays-owed-at-the-boundary), staged decoder and ordered bus. Populate the core and Mocha pins. R1d supplies the [dictionary decoder](#dictionary-decoder). The current [Sail fetch](model/model/postlude/fetch.sail) reads canonical words and [step](model/model/postlude/step.sail) advances four bytes. Full curation requires encoded fetch and checked correspondence under R-15-036a, R-15-036b, R-15-036c and R-15-036g.
      * **Owns** the remaining model operations, platform reset grants, platform time, non-timer wakeups and interrupt latency across live operations, remaining CSRs, system fault containment, memory requests through completion and [static prediction](docs/hardware/core-port-contract.md#static-prediction) under encoded fetch for R-15-019. R1c-ii and the fabric own [bus tag transport](docs/hardware/rtl-reparameterization-delta.md#24-the-tag-plane-and-the-bus-user-bits).
      * **Execute** by assigning functional units, staged decoding and flat memory to disjoint modules. One owner integrates shared types and substitutions. Bind actual authority, scheduled SRAM service, TSO stores, forwarding, fault delivery and the load filter. Classify displaced caches and the write buffer separately from structures removed by configuration.
      * **Check** live instructions through retirement, including faults, tags and redirects. Require curated elaboration, Guest CI lint and model-derived checks, the [netlist audit](docs/hardware/absence-contract.md#8-running-it-on-day-one) including A-09/A-10, and a positive prediction check beyond A-04/A-05/A-06.
      * **Join** the [first comparison](docs/assurance/rtl-cosimulation-harness.md#first-capability-comparison) to scheduled memory and real fabric checks. Preserve the independent SRAM and destination observations under legal refresh, fault and revocation cases.
  * [ ] **R1c · The RoT core and the required platform devices**
    * **Split at entry, and the split is by owner rather than by size.** The address map is a composition act R-15-002b already owns; the platform devices are route-(c) references from a pinned tree; and the RoT core is neither, being the one block on this milestone with no fitting start-from, so it leaves this item entirely for the route-(a) group. The start-froms the other two want are pinned and untouched: `lowRISC/mocha` supplies a bus, a boot ROM, a UART and a top, and R1a is landed beside them, the capability format's algebra cross-checked at 658,659 vectors with no disagreement and twelve seeded defects killed.
    * **Map before top:** [the frozen composition](model/config/verifiedos.json) now declares serial, block and boot-ROM windows for the attested devicetree, refusing bad placement (R1c-i). No aperture count is maintained by hand (F-205). The SoC top/bus remain to implement; R-15-092 does not explicitly name them, though fixed-function sequencing may reach link logic. Author the top against this map, avoiding an implicit mapping decision as at M6.4.
    * **RoT moves to route (a).** [§2](#2-root-of-trust-sail-scalar-rv64cheri-core--coq-firmware)'s uniformity means shared Sail model, compiler and capability format plus 64-bit reach, avoiding format conversion and 4 GiB windowing. R1a and M3.1's hart-15 composition already provide these. R-15-108 permits per-class issue width/pipeline depth; it supplies no requirement to reuse C-class microarchitecture.
    * **Proof boundary:** sharing application RTL would inherit R-15-097's unavailable full-core refinement at R-15-194's trusted RoT. Store/forwarding buffers, bus shim, interlocks and debug drive proof complexity beyond ISA size. A minimal in-order cache-free core avoids those features and fits R-15-091's closing method: S7's Kami/Kôika examples are RV32, in-order and cache-free, as is [§11](#11-building-an-fpga-from-it-all)'s existence proof.
    * **A register gap is reported and not closed.** R-15-090's acceptance names three cores, the CHERI-CVA6 front end, Ara and Gemmini, and the RoT core is not one; R-15-092's authored list names three blocks, the DMA fabric, the TDM NoC and the fixed-function sequencers, and the RoT core is not one either. So the block's route is unassigned while R-15-194 puts it in the TCB, and the plan has been reading it onto the imported side by default. Which entry names it is a register act, and a register act reruns the review gate.
    * **Estimate boundary:** the RoT moves outside the grand total with unpriced route-(a) [hardening](#11-building-an-fpga-from-it-all). M8b consumes the [accepted map](docs/implementation/completion-log.md#r1c-i-write-the-mmio-windows-into-the-composition) and the devices alongside the C-class core to boot the composed image; authored RoT refinement stays deferred.

    * [ ] **R1c-ii · The platform devices and the SoC top**
      * **Independent device observations:** apply the [integrated device comparison](docs/implementation/contracts/device-registers.md#integrated-device-qualification-comparators) at the top-level join. Keep the decode, completed device effects and acknowledgement tied to the same operation. A trace that exercises a candidate register sequence still needs all route, reset and effect checks under the local contract.
      * [R1c-ii-a](docs/implementation/completion-log.md#r1c-ii-a-qualify-standalone-rtl-block-image-persistence) accepts standalone RTL persistence through the existing host-image owner. R1c-ii-b connects that adapter to the SoC device and observes the integrated effects.
      * **Standalone device checkpoint:** [The platform device contracts](docs/hardware/platform-device-contracts.md) select the DTB/error route and implement bounded UART character and logical block PIO wrappers with generated owner constants. Simulation covers progress, reset priority, write tears and routing. The core-facing top, integrated UART and block backends, Sail route alignment and full SoC differential gate remain open.
      * **Execute:** Bind the standalone wrappers and R1c-ii-a persistence adapter to the map while R1b develops. One owner binds the top and shared tag interface. M5.3 supplies the modeled block-device semantics. Join real core/device outputs and M0.16/M3.6a modeled sequencing independently of physical M3.6b closure.
      * **Dispatch. Start:** R1c-i's map, reviewed device contracts and R1b's port contract. **Owns:** device wrappers in separate modules and one SoC integration owner. Use the selected block-device and unclaimed-IO interfaces alongside the independently specified UART wrapper. **Check:** device-level simulation and elaboration with the required gitlinks populated in this lane. **Join:** R1b's real core ports, the contracted devices and tag fabric for whole-SoC elaboration. Checkout provisioning is a lane setup action, not a dependency on completing the scalar core.
      * Boot ROM and UART taken from `lowRISC/mocha` as route-(c) functional references, on the disposition every imported core here already carries, with the SoC top authored over the map R1c-i writes. The authored RTL block wrapper follows the device interface shared with M5.3. SoC integration will use R1c-ii-a's host-image adapter.
      * The [generated map](rtl/vos_soc_map_pkg.sv) uses composition placement and the [Sail bitmap extent](model/model/core/revocation.sail#revocation_bitmap_bytes) for revocation. K-88 checks the projection and K-65 checks shared placement across shipped compositions.
      * **[Decode](rtl/vos_soc_decode.sv):** identify the region containing the whole access, apply its `pmaCheck` permissions (`model/model/sys/mem.sail`: fetch/`executable`, load/`readable`, store/`writable`), and identify its aperture. Reject the fourth access-kind encoding with both bits asserted: it has no model constructor; treating it as a permission conjunction would admit executable/writable main memory. For unclaimed IO, the route wrapper implements the selected DTB read and decode-error policy. Align Sail's RAM fall-through with that policy before whole-SoC comparison.
      * **The devices' disposition is recorded where the fabric's already is.** [The provenance record's §4b](rtl/synthesis-provenance.md#4b-the-platform-devices-route-and-what-the-reference-carries-that-this-design-does-not) states the route-(c) reading, that no [§2](rtl/synthesis-provenance.md#2-the-absences-the-contract-enumerates) row is owed on the record's own grammar, and what the reference carries that this design does not take: the ROM controller at the pin is OpenTitan's measured-boot ROM whole, scrambled under a nonce and key the bring-up SoC itself marks as needing replacement, digested by a KMAC configured with masking off and reporting to a power and a key manager, where R-09-002 puts measurement in the RoT. `lowRISC/mocha`'s licence is read and recorded at R1's landing and the row stands; what [THIRD-PARTY.md](THIRD-PARTY.md) gained is the two vendored subtrees the enumeration under that row had not named, one of which is where these devices live.
      * **Tag granule:** set the frozen 64-bit granule in the authored SoC top. Mocha's `top_pkg.sv` and `axi_sram.sv` describe its own top-level glue. Pass the selected granule through the tag controller's `CapSize` parameter when integrating the fabric. [Tag-plane wiring](docs/hardware/rtl-reparameterization-delta.md#24-the-tag-plane-and-the-bus-user-bits)
      * Exit evidence: `run.py rtl lint` green under Verilator 5.032 at **3 of 3 sources under rtl/**, two authored and one generated; `run.py rtl provenance` parsing **18 absence rows and 8 removal rows** with no finding; the checker green on **all 91 rules**, with **all 108 mutants killed against 107**, one of them new and seeded at the second host row of the generated table, the repair path clean on a second `--fix` and the registry covered; K-88 at **3 generated artifacts, 2 of them held against what their generator writes here and now**; the co-read ledger unmoved at **1,394 pairs**, no register entry or prose span having been touched; the tools' own suite green over **39 modules and 361 cases**; both type checkers clean under ty 0.0.75 and ruff 0.16.5; the SoC map's own emitter measured at **3.95 ms** per run over fifty in-process runs; and `run.py model bundle` re-emitted at **4,562,196 bytes** with one owner hash moved, the comment repair in `core/platform_config.sail` being a byte change to a Sail source the bundle records. **No elaboration figure is quoted and none was taken**, which is what makes this landing partial.
      * **Partial boundary:** keep the item open without a `Landed:` tier, as M0.8c does for partial evidence. R-15-002d/**K-101** now hold non-executable device regions across the three compositions/template; nothing holds the boot-ROM readability judgment or unresolved console decision. **K-88** checks generated map bytes, not those decisions.
      * Ten findings.
        * F-229a is closed by the [authored block-device wrapper](docs/hardware/platform-device-contracts.md#block-device-start-from-and-backend). The [pinned standalone comparison](docs/implementation/completion-log.md#q49c-compare-device-transitions-and-independent-address-routes) checks the selected route and device behavior. R1c-ii-b retains the SoC binding.
        * **The boot ROM's region refusing an instruction fetch is right, and the premise handed to this item is false.** R-09-006 has the RoT verify the boot payload, place the verified M-mode image in main SRAM and release the boot core into the measured chain, so the application core's first fetch is into main memory; R-09-003's ROM is the RoT's own metal-mask ROM on its island, which is a different ROM with no aperture in any composition. So nothing on this die fetches from `platform.boot_rom`, *the fetch is the one access a boot ROM exists for* is a claim about a bring-up flow this chain replaces, and the composition decision is taken by declining it: the region stays readable and not executable, and the attested devicetree sharing it stays non-executable with it. **Taking it by declining is still writing it down**, and the four live artifacts that carried the premise as a claim and handed the decision forward say it now, the three shipped compositions and [platform_config.sail](model/model/core/platform_config.sail); a decision recorded only in a note would have left every reader of the composition holding the old one.
        * **The console arm stays open, half its ground is discharged, and the gap was indexed by nothing.** R1c-i's note hands the arm on under an id that belongs to another item's provisioning finding, so nothing in [the findings register](docs/assurance/findings-register.md) indexed the console gap at all, and the counted-block rule structurally cannot see that: it pairs a note's count against the register's entries and reads no id a sentence names. The entry is F-229c and the handing note is repointed at it. On the arm itself, half the ground is gone: R1c-i deferred the transmit-only door partly because its shape would be selected there rather than at the item that brings the device, and the shape is the imported device's, `uart` at the pin placing `WDATA` at offset `0x1c` above `RDATA` at `0x18` and `STATUS` at `0x14`. What stands is enough: the register obliges no console at all, so the door is an obligation authored at the composition either way, and the arm is one act across two sides where this landing carries neither the RTL top nor an elaboration to pair a model door with. Reported and not closed.
        * **The core-facing top can proceed.** Use the [contracted ports](docs/hardware/core-port-contract.md#what-stays-owed-at-the-boundary). Populate the required gitlinks per lane for elaboration. Whole-SoC checks wait for the implemented ports, register-width readings, flat memory path and tag plane.
        * **Elaboration requires populated inputs in its own lane and a review at the SoC boundary.** Initialize the pinned gitlinks the selected file list actually needs, including `opentitan` and any consumed `mocha` sources; a primary checkout's population does not provision a linked lane. This is setup work, not an unavailable upstream. The record's A-11 and A-12a grounds refer to the core netlist; review them against the actual whole-SoC enumeration before claiming those absences at the wider boundary (R-15-103).
        * F-229f's [unclaimed IO route](docs/hardware/platform-device-contracts.md#unclaimed-io-and-the-attested-device-tree) agrees on the generated DTB in Sail and the ordered RTL bus. Check delivery from the authenticated loader during boot.
        * F-229g is closed for generated decode at `4747c899`. The pinned Verilator 5.054 device bench passed 259 assertions, including the revocation aperture's first and last complete words and refusal at or crossing its end. The SoC still needs the actual memory and forwarding results connected through the load filter.
        * **A host row of the generated table is priced by its generator and not by the wave, and this row is the case that shows the difference.** The tools' README recorded the first host row's cost as a wave figure and predicted a second would move it again; the relation behind that pair is the generator's own runtime times the sandbox count, and this generator runs in 3.95 ms against the first's 0.15 s, so the relation prices this row under half a second while five runs of the wave itself averaged 46.5 s on this host between a fastest of 43.1 s and a slowest of 48.9 s. No wave measurement here can see it: the wave's own run-to-run spread is an order of magnitude above the row's whole price. Repaired at the README by stating the relation rather than the pair, which also retires two wall-clock figures that had stopped describing the wave; the spread is quoted over the wave and never over `tools/check.py`, which runs warm in about 2 s here and is the instrument the sandbox count multiplies rather than the multiplied thing.
        * The [RTL license scope](THIRD-PARTY.md#rtl-license-scope) distinguishes Mocha's top-level annotations, vendor manifest and file-specific notices. The OpenTitan and patch subtrees carry Apache-2.0. Other imported blocks have their own terms.
        * **One list served two loops, and the second authored source under `rtl/` would have broken the one that is not about it.** `run.py rtl crosscheck` compiled the whole authored tuple behind its testbench, so the tuple was simultaneously *what lints* and *what the capability cross-check compiles*; adding a module about the address map to it would have made that loop fail for a reason that is not about the format, which is exactly what its own source list is written narrowly to avoid. The format package is named apart and the cross-check takes it alone.
      * [R1c-ii-c](docs/implementation/completion-log.md#r1c-ii-c-exercise-routed-uart-and-block-transactions-at-the-device-boundary) connects the UART and persistent block device to the mapped request port. The core must still supply transport and authority.
      * [R1c-ii-d](docs/implementation/completion-log.md#r1c-ii-d-exercise-mapped-revocation-and-capability-load-filtering) accepts mapped revocation and load filtering at the device port.
      * [R1c-ii-e](docs/implementation/completion-log.md#r1c-ii-e-exercise-ordered-scalar-bus-transactions-across-sram-and-mapped-devices) checks the ordered bus, stored and forwarded tags, mapped devices and imported AXI adapter.
      * [R1c-ii-f](docs/implementation/completion-log.md#r1c-ii-f-check-composed-io-and-the-full-device-tree-on-sail-and-rtl) checks the polled UART and the complete generated DTB on the ordered bus and Sail.
      * [ ] **R1c-ii-b · Bind platform devices and elaborate the SoC top** · 1.5 h, range 1–2 · X · beside the M8a chain
        * The [live device comparison](docs/hardware/core-port-contract.md#scheduled-stores-and-platform-devices) follows successful mapped stores through completion. The [data fault path](docs/hardware/core-port-contract.md#data-access-faults) traps on denied direct stores. The [scalar fault guard](docs/hardware/core-port-contract.md#scalar-fail-stop) stops the core on errors after buffered retirement. Join the stop output to the watchdog and contain outstanding transactions. The remaining estimate covers production authority and tag fabric attachment, modeled sequencing, authenticated DTB delivery, whole-system elaboration and integrated boot.
        * **Start:** R1c-i's reviewed map, R1b's core-port contract and the accepted standalone device boundaries. **Owns:** the core-facing top, real UART and block connections, revocation binding, Sail unclaimed-IO alignment and shared tag wiring. **Check:** device-level simulation and whole-SoC elaboration with the pinned inputs, followed by the integrated device route, reset and effect comparisons above. **Join:** R1b's real ports, the tag fabric, M0.16/M3.6a's modeled sequencing and R2's corpus and trace comparison.

<a id="dictionary-decoder"></a>

* [ ] **R1d · Implement and compare standalone dictionary decoders**
  * [R1d-i](docs/implementation/completion-log.md#r1d-i-resolve-the-dictionary-bundle-and-rom-interface) fixes the bundle and permanent dictionary interface for the standalone comparison.
  * [ ] **R1d-ii · Implement and compare the standalone Sail and RTL decoders**
    * [R1d-ii-a](docs/implementation/completion-log.md#r1d-ii-a-compare-the-standalone-decoders-at-the-reference-geometry) accepts the standalone comparison at the reference geometry with the fixture ROM.
    * [ ] **R1d-ii-b · Compare the standalone decoders at the frozen geometry and ROM** · 3 h, range 2–4 · I · after the M8a gate
      * **Start** with M1.8b's selected geometry and complete immutable ROM. **Own** adapting the pure Sail function, combinational RTL and independent vector packer to that geometry and ROM. Inputs include the complete bundle, slot index and immutable dictionary identity. Outputs distinguish the canonical word and occupied slots from a format trap.
      * **Check** every header and entry position, every allocated index against its exact canonical word and every unallocated index for refusal. Include adjacent escapes, last-slot escape, overlap, padding and upper/lower half reversals. Require Sail and RTL agreement with independently packed words and the same refusal site. Preserve the [profile format](docs/hardware/isa-profile.md#11-the-instruction-encoding) and [canonical word identity](docs/implementation/contracts/dictionary-word-repair.md#contract-and-acceptance).
      * **Join** M1.8b's final selection and R1b's fetch path. Before connecting encoded fetch, scope and price the installed encoder and PC, branch, fault and capability-boundary changes against the chosen mapping. The finite reflection proof under R-15-036c and full fetch correspondence still need their own estimates.

* [ ] **R2 · Reach corpus-green Verilator co-simulation with trace diff and BMC smoke**
  * [R2a](docs/implementation/completion-log.md#r2a-qualify-standalone-scalar-register-result-references) accepts the standalone M-extension, permutation and conditional-zero result references and their compiled refusal controls.
  * [R2b](docs/implementation/completion-log.md#r2b-qualify-the-capability-load-observer-and-adjacent-granule-reference) checks load fault attribution on synthetic observations and supplies the Sail references.
  * [R2c](docs/implementation/completion-log.md#r2c-check-rvfi-dii-v2-server-framing) implements the RVFI-DII v2 server framing and checks it against a fixture core.
  * [R2e](docs/implementation/completion-log.md#r2e-compare-live-scalar-capability-and-integer-retirements-with-sail) matches live scalar capability and integer programs to Sail and distinguishes probe faults from destination faults.
  * [R2f](docs/implementation/completion-log.md#r2f-check-live-memory-effects-and-replacement-instruction-models) checks live memory and revocation effects and matches the replacement instruction models and staged scalar core to the same Sail results.
  * [ ] **R2d · Run the integrated RTL comparison and bounded-model-checking smoke** · 14 h, range 13–15 · I · beside the M8a chain
    * **RVFI v2 extension and F-470 oracle checkpoint:** [vos_rvfi_frame_v2_ext.sv](tools/rvfi-harness/vos_rvfi_frame_v2_ext.sv), [vos_rvfi_frame_v2_trap_tb.sv](tools/rvfi-harness/vos_rvfi_frame_v2_trap_tb.sv), and [rtl_r2_r3_cosim.py](tools/vos/rtl_r2_r3_cosim.py) pass Verilator `5.054` across 3 retirements (31-reg `cclear`, 8-beat `cbo.zero`, capability fault trap `mcause=28`/`mtval=0x142`/`T 0 28`) and 43 effects, killing `5/5` compiled mutants (`drop_trap_record`, `swap_mtval_zero`, `truncate_cbo_zero`, `omit_cclear_reg`, `drop_uart_tx`), and pass `135/135` F-470 BMC assertions across 15 edge pairs. Curated-core attachment and full corpus/Yosys smoke remain open.
    * **Start:** the [co-simulation harness contract](docs/assurance/rtl-cosimulation-harness.md), R1b's core and the standalone harness controls. **Owns:** native RTL adapters, including instruction injection and reset, the integrated trace comparison and BMC smoke. **Check:** apply the full corpus, effect, timing and BMC predicates below. **Join:** R1b, R1c-ii and R3.
  * Actual-fetch runs use the [version-2 frame and current scalar probes](docs/assurance/rtl-cosimulation-harness.md#41-the-selected-observation-boundary). Generated instruction streams retain the RVFI-DII packet route. Both use the existing adjudicator with distinct observation and fetch claims. Device monitoring and multi-hart replay require real kernel and fabric inputs.
  * [The version-2 frame path](docs/assurance/rtl-cosimulation-harness.md#411-version-2-wire-format) carries the full ordered effect stream, including trap effects and scalar block-zero beats. The restored Sail executable reproduces every current golden manifest digest, and full-corpus transport detects every sampled effect change. Pinned Verilator reproduces the frame-writer fixture and the [staged scalar register-file probe](docs/assurance/rtl-cosimulation-harness.md#412-scalar-register-file-write-probe), including tagged and untagged writes. The writer now refuses a nonzero effect count without a retirement or trap; the focused frame simulation passes this control and all ten compiled writer mutations. Trap retirement, remaining effect probes, corpus comparison and BMC remain open.
  * The remaining estimate covers the formal front end, full RVFI decode and PC/writeback integration, additional effect probes, curated-core corpus comparison and bounded smoke. R2e covers the first [live scalar comparison](docs/hardware/core-port-contract.md#live-scalar-execution). The device-monitor and join-checker proposal remains separately scoped under F-403.
  * **Formal front end:** Use the [bounded sv-elab trial](docs/assurance/rtl-cosimulation-harness.md#formal-front-end-candidate) for the existing BMC prerequisite before writing a compatibility layer. Keep the current estimate until the curated-core trial identifies work actually avoided; the unresolved scope and instrumentation findings below still require their owner's disposition.
  * **Revocation join:** instantiate Q22a's holder/base inventory and schedule on the actual multi-hart/proxy/device paths. A missing acknowledgement or outstanding device transfer must refuse containment and reuse within the declared failure bound; the bounded host model supplies no RTL completion evidence. Price any added runtime or trace instrumentation at entry.
  * Prepare the RVFI-DII adapter and BMC harness beside the datapath using the existing fixtures. Extend the [first capability comparison](docs/assurance/rtl-cosimulation-harness.md#first-capability-comparison) to both memory classes and legal refresh boundaries as R1c-ii connects them. Reuse the trace normalizer and add multi-instance cases only against their reviewed composition.
  * **Dispatch. Start:** S11's protocol, the standing corpus and the reviewed RTL trace interface. **Owns:** the trace adapter and BMC harness, independently of datapath authoring. **Check:** adapter fixtures establish protocol handling only. **Join:** R1b/R1c-ii's integrated RTL for corpus and BMC evidence, and M4.4's kernel artifact for the multi-instance checks that the single-hart software lane cannot take. Specify that composition and its predicate before the corresponding run; a scalar ISA corpus alone does not establish multikernel disjointness.
  * The shared corpus passes under Verilator with the commit-trace diff against the golden model, `rvfi` the hook; a riscv-formal-style BMC smoke on the curated scalar core runs here as cheap bring-up evidence (R-15-094), distinct from the deferred FEV and refinement work.
  * **Rig reuse:** the existing generated corpus, automatic shrinking and [shared trace protocol](#10-emulating-the-hardware-reference-execution-and-rtl-comparison) reduce rig construction. RTL supplies struck M2's independent second executor as the hardware artifact itself.
  * The [live comparison](docs/hardware/core-port-contract.md#live-scalar-execution) covers successful SRAM cases on the staged core. [The co-simulation harness contract](docs/assurance/rtl-cosimulation-harness.md) states the selected retirement-frame route for actual-fetch corpus adjudication and the distinct RVFI-DII route for injected instruction streams (F-399); the pinned RVFI port's gaps as obligations on R1b's core-port contract (F-405); the corpus-green predicate, whose member scope F-400 holds open; the riscv-formal smoke's predicate, with a fairness assumption on liveness alone, and its plan at provisional depths over the integer computational forms of the base, M, bit-manipulation and conditional-zero extensions; and the revocation join as a specified input with its instrumentation priced as a proposal and nothing instantiated. [vos/rtltrace.py](tools/vos/rtltrace.py) decodes the frame, refuses malformed and partial frames as protocol failures and adjudicates the rest through `trace.adjudicate`; [tools/rvfi-harness/](tools/rvfi-harness/) holds the SystemVerilog writer, and `testrig adapt`, `carry`, `framesim` and `bmc` run them. **Found:** the elided trap CSR, capability-register and further-access records that a v1 comparison cannot see (F-401); the absent smoke inputs on an arm64 guest (F-402); late device-monitor and join-checker instrumentation still outside this cell's price (F-403); `testrig bridge --template random` fail-stopping on consecutive trapping injected words (F-404); riscv-formal's signed division and remainder models dividing unsigned outside its alternative-operations mode, which the curated core does not have (F-470); and the imported decoder coupling `Zbkb` and `Zbkx` to `ZKN` and permitting `clmulr`, corrected by R1b-iv in the staged core (F-471). **Owed:** the complete curated top with remaining effect probes and platform bindings, the declared member scope; the smoke's four inputs, the models its plan owes in place of riscv-formal's, and its first-run depths; the RVFI-DII v2 live-core attachment; and the revocation join's instrumentation and joins.
    * At `75590974` the corpus carry held all 27 golden traces to their manifest digests and carried 20 members whole: over all 27 the frame's view holds 18,901 records over 10,049 retirements, and the 20 whole members hold 15,792 over 8,352. The other 7 were refused at 13 `cbo.zero` retirements wider than a curated mask and 2 `cclear` retirements that write several registers, and 641 of 641 seeded single-field changes were reported, none stillborn.
    * At `c68e9163` the lane's own carry, run on the host by an untracked scratch driver over the same 27 digest-checked traces with only the emulator run substituted, printed the same figures on separately scoped lines and reported 672 of 672 seeds, 31 of them from the added trap-flag seed.
    * At `75590974` the writer returned the synthetic fixture and the 20 whole members' 8,352 retirements field for field under Verilator 5.052, with 0 warning lines under `-Wall` and UNUSEDPARAM and UNUSEDSIGNAL waived.
    * At `c68e9163` the frame simulation's `--controls` run killed all 5 tracked writer mutants, none stillborn, and at `842249fd`, with R1b's root, mode and member seam merged, it killed the same 5 under the same waivers.
    * At `76a28723` an untracked scratch bench under the pinned Verilator 5.052 evaluated riscv-formal's generated division expressions as they stand at the revision HW-12 cites: `div` gave 0x5555555555555553 for -6 / 3 and 0 for -7 / -2, `rem` gave 1 for -6 rem 3 and 7 for 7 rem -2, `divw` gave 0x55555553 for -6 / 3, and `remw` gave 0 for -7 rem 2^32, where RV64M gives -2, 3, 0, 1, -2 and -7. The same expressions through a separately declared signed wire, with `remw`'s zero test on the low word, gave RV64M's values, and 6 / 3 agreed throughout. Yosys, which the smoke runs, was not run (F-402).
* [ ] **R3 · Boot the image in co-simulation and publish the versioned RTL artifact** · 13 h, range 9–17 · I · beside the M8a chain
  * **Boot-compare harness checkpoint:** [r3_boot_compare.py](tools/vos/r3_boot_compare.py) implements ELF readback verification and Sail-vs-RTL boot digest comparison with `6` refusal controls (`test_r3_boot_compare` passing). Live curated-core RTL boot and versioned artifact publication remain open.
  * [R3a](docs/implementation/completion-log.md#r3a-rehearse-verified-image-loading-and-reset-release) checks staged image readback, reset release and boot observation on a simulated memory fixture. The live RTL adapter and execution remain open.
  * **Execute:** Prepare image loading and digest comparison alongside R2/M7.1. Use their accepted artifacts for the final run without waiting for M7.2/M7.3. Publish the exact RTL, configuration and image identities together with the [load, reset and observation boundaries for M9 replay](docs/hardware/fpga-bring-up.md#exercise-the-loader-end-to-end). Keep the board driver and transport checks in M9.
  * **Dispatch. Start:** the image and trace contracts for boot-harness preparation. **Owns:** the RTL image-boot comparison and artifact publication. **Check:** the console and event digest criterion below. **Join:** R2's accepted RTL and M7.1's actual composed image and reference digest. M8b has a software-artifact dependency even though it does not wait for the M8a ceremony or M7's separate measurements.
  * The composed purecap image (M7's) boots on the RTL in Verilator to the same console and event digests as the golden emulator; the **RTL artifact of record** ([§11](#11-building-an-fpga-from-it-all)) is versioned and published.
  * Apply the [routine boot handoff](#routine-boot-handoff-to-rtl) when the exact RTL artifact and comparison are accepted.
  * **One risk is recorded here rather than discovered at the freeze**: with M1.8b's ordered act now behind the M8a gate, this artifact is explicitly a pre-freeze artifact, so if the freeze later admits a compressed bundle format its decoder is rework.
* [ ] **R5 · Second-class macro qualification evidence** · 31.5 h, range 18–45 · X
  * **Preparation authored:** [The macro qualification protocol](docs/hardware/macro-qualification-protocol.md) maps the R4 measurands to specimens, instruments, corners, uncertainty and refusal rules. All physical values remain pending; a protocol is no qualified macro or supply claim.
  * **Gain-cell evidence input.** Screen shielding and transistor geometry for write-wordline feedthrough. On the selected repaired macro, measure the margin after write shutoff and discharge release, including lifetime drift, and charge the realized layout and electrical overhead to usable density, access timing and power. Supply qualified bank and deck disturbance bounds to composition before separate domains are placed across those boundaries. [Z2RAM and related experiments](docs/hardware/second-class-macro-architecture.md#nagare-labs-z2ram) · [Disturb campaign](docs/hardware/macro-qualification-protocol.md#sigma_disturb)
  * **Execute:** Prepare specimen, corner, repair and provenance protocols from R4 now. Split density/layout, latency/retention, discharge and activation campaigns where specimens and lab capacity permit, all on one macro identity. Reuse observations at consumers; qualification waits for the complete required package.
  * R-15-247m's obligations as one package: measured usable density from a **repaired megabit-class macro** carrying complete tag, ECC, refresh, discharge, and routing overhead; the four per-class latency constants; the retention corner as a measured interval; bank-granularity tag discharge with a characterized worst-corner dwell and a dwell-invariant fail-stop indication; and the simultaneous-activation envelope against droop, thermal coupling, and endurance at the M0.17 bank granularity.
  * These are **qualification gates, not re-open conditions**: a macro that misses one is a part that does not qualify, not an architecture that reverts.

* [ ] **R5a · Qualify first-class sensitive-state and key lifetimes** · 21 h, range 14–28 · X · physical evidence after specimens exist
  * **Preparation authored:** [The sensitive-state lifetime protocol](docs/hardware/sensitive-state-lifetime-protocol.md) covers every live/saved copy, ordered and abrupt loss, off indications and maximum recoverability bounds. Minimum operational retention supplies no confidentiality maximum; specimen and laboratory measurements remain open.
  * **Execute:** Prepare specimen, power-path, temperature and provenance protocols beside R5. Inventory plaintext, key, expanded-key and derivation-state copies across the first-class macro, registers and dedicated key storage. Evidence analysis requires supplied raw characterization tied to those specimens and protocols. If it is unavailable, this item owns creation of a separately priced measurement child and names its evidence provider before characterization is commissioned. Cover abrupt loss separately from orderly zeroization, cooling, discharge and retained-power states under declared service-life corners, including the evidence that an OFF/erase confirmation actually entails destruction of data, tags and check bits.
  * **Done when:** the evidence states a maximum confidentiality-relevant recoverability window for each claimed storage path, its tested scope and uncertainty; an operational minimum retention guarantee cannot supply it. The [remanence threat decision](docs/hardware/remanence-threat-decision.md) requires these lifetimes together with R5's bulk evidence for the production all-copy power-loss gate under Q50d. Missing evidence holds the production laptop release.
  * **Estimate boundary:** engineering protocol and evidence analysis only, sharing R5's lab infrastructure where possible. Specimen procurement, fabrication and lab calendar are external dependencies; new erase hardware, memory cryptography or laboratory campaigns receive a separate priced scope before commissioning. No physical qualification is credited at M8a.

**RTL subtotal:** 120.3 h · 2% · 29.7 h complete · open range 61.4–119.8 h.

### M8–M10 and later

**The software and co-simulation gates close independently.** M8a consumes M7 and its roster measurements. M8b consumes R3, including its comparison against M7.1's image. Neither gate repeats the other's review; changed shared inputs invalidate the affected evidence.

* [ ] **M8a · Software MVP: M7 complete** · 2 h, range 1–3 · I
  * **Opening evidence still required.** The [single-image development replay](tools/composer/README.md#single-image-scalar-replay) exercises all six roles. The RoT release, actual root distribution, installed storage and service recovery, [production admission foundations](#production-admission-foundations) and M7.1c verdict remain open. Q39 and Q43 retain their Host CI and cold Guest CI requirements. M7.2 and M7.3 need the accepted image's workload and reservations.
  * **Execute:** Review the M7 image and both roster-measurement verdicts as one settled package. Reuse valid component and host evidence; rerun only changed or unresolved inputs. The gate adds no RTL wait and claims no deferred hardware qualification.
  * The whole base system running in emulation: the composed stack boots in the spec's [§9](docs/spec.md#9-boot--root-of-trust) order on the golden emulator, cross-checked, corpus green, with the roster's allocation-churn and ring parameters measured off it.
* [ ] **M8b · Co-simulation MVP: R3 complete** · 2 h, range 1–3 · I
  * **Execute:** Accept R3's exact artifact and image comparison without waiting for the M8a ceremony. Reuse the corpus and boot evidence at the same identities; changed RTL, configuration or software renews affected checks. Physical macro qualification remains separate.
  * The RTL artifact of record in hand, corpus-green under Verilator and booting the same image to the same console and event digests.
* [ ] **M9 · Synthesize and boot scalar purecap on FPGA** · 30 h, range 20–40 · X
  * **Execute:** Prepare the selected board's pin, clock, reset and memory constraints and synthesis scripts beside R3. [Inspect routed memory paths](docs/hardware/fpga-bring-up.md#rehearse-the-memory-path) early and reuse the capability cases in block RAM where they fit. [Simulate the host loader through final delivery](docs/hardware/fpga-bring-up.md#exercise-the-loader-end-to-end), including reset, truncation and receiver delays.
  * **Check:** [Bind fit, applied constraints and timing closure](docs/hardware/fpga-bring-up.md#accept-the-board-run) to the exact bitstream built from the accepted R3 artifact. Retain each corpus result and [separate target cycles from transfer and host time](docs/hardware/fpga-bring-up.md#separate-execution-from-transport).
  * **Join:** Boot the M1–M7 purecap images directly and compare them with M7. M0.10's two verdicts remain required on the board. The [shared differential corpus](docs/assurance/differential-corpus.md#6-how-a-run-is-adjudicated) passes and the unchanged composed image reproduces M7.1's console and event digests. M0.6f excludes `riscv-tests`. A board-only suite cannot replace either verdict. Deriving additional [Isla vectors](#0-the-discipline-two-languages-two-golden-models) from the frozen model remains unpriced.
* [ ] **M10 · Extend CHERI checks across V/M/FEC datapaths** · 45 h, range 30–60 · X
  * **Execute:** After shared memory/tag interfaces are reviewed, separate V, M and FEC authoring packages. Prepare contracts and model-derived tests during scalar work, but admit implementation only under each unit's measured-need conditions; the M package also needs M0.8c's surface. Integrate and measure one class at a time on the accepted scalar platform.
  * Extend the V/M/FEC datapaths to capability checks (the genuine new RTL, [§18](docs/spec.md#18-realization)), the scalar core and purecap software are already in hand from M1/M9, so the FPGA then matches the golden model across all core classes.
  * **CHERI-RVV boundary:** [§11](#11-building-an-fpga-from-it-all)'s design precedent supplies no hardware or estimate discount. Its amortized bounds check remains relevant to M0.8b's per-element discard and R-15-085a's vector-memory costs; R-17-041 still lacks measured magnitudes.
* [ ] **M9a · Discharge and refresh droop model** · 12.5 h, range 8–17 · X
  * **Execute:** Prepare activation analysis from M0.17/R5 interfaces alongside qualification. Reuse macro measurements; join measured silicon, frozen bank granularity and composition capacity before publishing the admitted set. Coordinate shared lab resources rather than serializing preparation behind software gate dates.
  * Close the simultaneous-activation set against measured IR-drop, thermal-coupling, and power-signature limits at composition capacity and at the frozen bank granularity, then feed the admitted set back into the [§11](docs/spec.md#11-updates) mode-transition budget and R-15-247g.
  * It lands after both gates because it wants measured silicon behaviour that M0.17's exploration and R5's macro evidence only bound; its explicit work-order disposition keeps it outside both early gates; neither gate figure silently absorbs a later physical-evidence duty.

The CHERI-CompCert **secure-compilation criterion** (robust preservation; the *functional* backend already landed in M1), the binary-level constant-time verifier, the masking obligations (the *d*-probing and composition theorems on the crypto artifacts with the Coco-class netlist discharge, R-05-004a, R-15-053a, [§4](#4-verified-crypto-core-coq)), the R-16-008f detection theorem, the certifying-Rust *certificate* mode, the full VST refinement proofs, WCET, and RTL ⊑ Sail refinement, form the hardening program of [§5](docs/spec.md#5-languages--verification)/[§6](docs/spec.md#6-trusted-computing-base-exhaustive)/[§18](docs/spec.md#18-realization), each piece replacing a golden-model component *in place* and checked against the reference this plan produces. The R-05-023a validation instrument and required post-CompCert records already enter at the [pre-M8a admission handoff](#production-admission-foundations). Its first non-fast-path artifact opens the checker-binary question in [architectural alternatives](docs/background/architectural-alternatives.md).
**Hardening entry acts:** instantiate R-17-039a's PMP-backstop, IOMMU, MTE, shadow-stack and initialization-plane fallback dispositions per block, naming each landed rung, FEV coverage and imported core still at evidence tier (R-17-039, R-17-037); state the already-selected R-17-058d combined-adversary reduction plan beside masking; and rehearse R-15-053a leakage and R-16-008f single-fault/dictionary-bundle bring-up characterizations on FPGA before first-silicon execution. FPGA leakage and bring-up fault rehearsals validate the harness, not the silicon axioms.

**Hardening opens through reviewed semantic interfaces, not by assigning all proofs serially.** The cells below price qualification at the named proof and hardware boundaries. Prepare source and licence readings within each task; the probing model owns the circuit, leakage and adversary interfaces. Arithmetic and Boolean composition can be developed in parallel after those interfaces and their predicates land. The combined reduction may prepare its statement independently but closes only on the actual detection, countermeasure and composition premises. Unpriced prerequisites get owners and estimates before implementation, not an assumed proof status.

Each task starts with a concrete witness and a refuted alternative, then extends to its full quantified statement. Reuse the admitted prover environment and upstream statements; do not reproduce a foreign toolchain unless that experiment decides a stated uncertainty. Integration audits the exact assumption sets and shared model revision.

* [ ] **Post-M10a · Author the probing model in Coq**
  * `Post-M10a-i` completes the glitch-robust PINI/SNI composition theorems, adaptive `ProbeStrategy` equivalence, and difference-only vs. register-pair transition witness in `ProbingModel.v`; `Post-M10a-ii` retains `U-20`'s external probabilistic foundation, full semantic review, and physical silicon correspondence.
  * [ ] **Post-M10a-ii · Qualify external probabilistic foundation and semantic review for probing model** · 12 h, range 8–16 · X
    * **Join:** `U-20`'s qualified probability/game foundation, full `R-05-150` semantic review, and silicon/netlist correspondence (`R-15-053a`, `R-05-004a`, `R-17-058a`).
* [ ] **Post-M10b · Qualify and author the arithmetic composition half**
  * `Post-M10b-i` completes arbitrary-order `(n+1)`-share prime-field operations, `k`-stage refresh-pipeline security, exact cardinality-to-conditional-probability equality, and reused-mask/missing-barrier refutations in `ArithmeticComposition.v`; `Post-M10b-ii` retains source qualification against the Lean artifact, arbitrary-order glitch/transition netlist correspondence, and `U-20` foundation join.
  * [ ] **Post-M10b-ii · Qualify arithmetic source correspondence and glitch-extended netlist relation** · 16 h, range 10–22 · X
    * **Join:** Lean source qualification (`docs/assurance/proof-reuse/crypto.md#prime-field-masking-in-lean-4`), glitch/transition netlist correspondence (`R-05-004a`, `R-15-053a`), and `U-20`'s external probability foundation.
    * **Source qualification:** the [Lean prime-field inventory entry](docs/assurance/proof-reuse/crypto.md#prime-field-masking-in-lean-4) supplies a checked preimage-cardinality statement for single-wire observations and fresh masks between stages. Its translation to a conditional-probability bound is informal, independent replication is unestablished, and neither the required arbitrary-order leakage model nor R-17-058d follows from it; wherever that source is used, prove the cardinality-to-probability connection alongside the required *d*-order glitch/transition netlist relation.
* [ ] **Post-M10c · Author the Boolean composition half**
  * **The nearest source is EasyCrypt's Boolean masking proofs, and it is a source in the weakest of the three senses** (R-18-001a). EasyCrypt is its own logic and its own checker rather than a Coq library, its masking line is NI and SNI over GF(2^n) and predates PINI, and the 2026 movement in the area is in checkers rather than in provers. One 2026 result is pinned for its technique and not its artifact, probing security routed through conditional independence in a separation logic for exactly that, and it is stated on paper with no mechanization.
  * `Post-M10c-i` completes `BooleanComposition.v` with `GF(2)` sharing, arbitrary-order glitch-robust DOM/HPC AND and linear gadgets, straight-line DAG composition, full FIPS 197 AES S-box and Keccak χ proofs, and barrierless/reused-randomness refutations; `Post-M10c-ii` retains R-05-004a masked-datapath netlist lowering, Coco-class/PROLEAD checker joins, and `R-05-150` review.
  * [ ] **Post-M10c-ii · Connect Boolean masking proofs to masked R-05-004a netlist gadgets** · 16 h, range 10–22 · X
    * **Join:** `R-05-004a` HPC/DOM AES and Keccak RTL/netlist correspondence, execution-aware netlist verification, and `R-05-150` review.
* [ ] **Post-M10d · Author the R-17-058d reduction theorem**
  * `Post-M10d-i` completes `CombinedReduction.v` with the single-fault-per-activation execution model, share-domain-separated `(d+1)`-share probing security, the R-17-058d effective-versus-share-confined reduction theorem at unreduced order `d`, parametric positive witness, and three refutations; `Post-M10d-ii` retains U-19 final-binary detection and R-05-004a masked netlist countermeasure joins.
  * [ ] **Post-M10d-ii · Bind R-17-058d reduction to U-19 binary detection and masked netlist countermeasure** · 16 h, range 8–24 · X
    * **Join:** `U-19`'s actual binary/ROM detection theorem (`R-16-008f`), the separately authored and priced `R-17-058d` masked netlist countermeasure construction, and shared silicon model revision without weakening the fault quantifier or probing order.

**M8–M10 subtotal:** 231.9 h · 5% · 80.4 h complete · open range 96–207 h.

## Build-loop instruments

These items count toward the grand total, outside milestone subtotals, with one estimate cell each. Benchmark every change before adoption; canonical `-O2` RelWithDebInfo remains the exit criterion.

**Instrument subtotal:** 38.8 h · 1% · 38.8 h complete.

## Estimate and schedule basis

Reprice from representative accepted local proofs or curated-core qualification
that remove named work. Existing cells already include tactic retrieval,
incremental checks and generated corpus savings. Research-scale formalizations
show feasibility and collaboration patterns. Local audited proofs, measured
cost and remaining dependencies determine local estimates.
[Proof tooling decisions](docs/assurance/proof-assistance.md#proof-tooling-decisions) · [SystemVerilog qualification](docs/assurance/rtl-cosimulation-harness.md#7-the-bounded-model-checking-smoke) · [Research-scale formalizations](docs/assurance/proof-reuse/foundations.md#research-scale-formalization-as-planning-evidence)

Open work classes run from A (pinning, configuration and mechanical curation),
through B (semantic porting and tool re-homing with differentials) and C (new
systems code with functional checks), to D (RTL and FPGA). Each range records
that task's uncertainty. [Estimate conventions](#checklist-conventions)

Attended actuals measure elapsed session intervals with overlapping build waits
apportioned approximately. Agent-parallel actuals sum session wall time.
Fit measured items against their earliest estimates by mode and authority pool.
Retained weights contribute to completed scope only. The ratios inform range
width, leaving item midpoints intact. The limited attended external-authoring
pool informs a separate calibrated total. An item's execution mode is unknown
at pricing, so the agent-parallel fit stays descriptive.
[Attended calibration](#calibration-record) · [Agent-parallel calibration](#the-agent-parallel-series)

Plan for 10–20 attended hours per week. Reserve independent review, integration
and build slots first. When those queues grow, finish a pending join before
opening another lane. With only one lane, take the missing input that releases
the next consumer and use external waits for the next independent handoff.

At each shared run, compare the elapsed interval from available inputs to
accepted join with comparable earlier work where timing exists. Record review
and build waits, rework after input changes and which repeated builds or proofs
were actually avoided. Count concurrent time once for elapsed delivery
and charge every worker to its own execution clock. If coordination or
revalidation costs more time than overlap saves, combine those tasks on the
next run. Retain every separate acceptance verdict. Until comparable runs
exist, report the blocking input and leave elapsed savings unmeasured.

The splits of U-26, Q10, Q34g, Q34h and M6.2b-0b allocate work by deliverable
within each authority pool. The [proof reuse decisions](docs/assurance/proof-reuse-bearing.md#proof-production-and-replay)
identify the next comparisons. Source reading alone removes no proof work.
The latest fixture adjustments estimate avoided setup in attended hours.
They count the suspended-import case once at Q34g-i, the receiving check at
Q34f-ii, the independent layout control at Q50c and the changed-byte control
at U-26-ii. The ranges retain adaptation to real producers and every proof
and target gate. No elapsed saving has been measured.

The engine gives the largest share to resumable collection and live roots.
The checker gives it to conversion and structural proof. Both reserve time
for integration, refusals and independent checks. Revisit the allocations
against the first real clients before widening scope.
[Current summary](#current-summary) · [Sequencing](#sequencing)

<!-- calibration-results:start -->
| Mode | Pool | Measured items | Estimate h | Actual h | Actual/estimate |
| --- | --- | --- | --- | --- | --- |
| attended | I | 46 | 260.4 | 186 | 0.71 |
| attended | X-read | 14 | 45.5 | 26.9 | 0.59 |
| attended | X-authored | 3 | 18 | 25.5 | 1.42 |
| attended | All | 63 | 323.9 | 238.4 | 0.74 |
| agent-parallel | I | 65 | 437.4 | 134.2 | 0.31 |
| agent-parallel | X-read | 11 | 107.5 | 36.9 | 0.34 |
| agent-parallel | X-authored | 47 | 377.9 | 46.8 | 0.12 |
| agent-parallel | All | 123 | 922.8 | 218 | 0.24 |
<!-- calibration-results:end -->

### Calibration record

One row per completed attended item, in document order, records its authority pool and earliest estimate from the plan's history: `I` for repository authority, `X-read` for reading, pinning, installing or measuring an external artifact, and `X-authored` for authoring against external authority. Actuals come from item cells. Missing estimates or actuals use `n/a` in both columns and are excluded; retained original estimates and ranges stay in completion notes. Agent-parallel items use [the separate record below](#the-agent-parallel-series). `tools/check.py` checks completed-item membership in both directions and derives all calibration counts and ratios.

| Item | Pool | Estimate |
| --- | --- | --- |
| S1 | I | 12 |
| S2 | I | 3 |
| S3 | I | 2 |
| S4 | I | 1 |
| S7 | X-read | 6 |
| S8 | I | 5 |
| S9 | I | 3 |
| S10a | n/a | n/a |
| S10b | I | 2 |
| S11 | X-read | 6.5 |
| S12 | I | 3.5 |
| S13a | n/a | n/a |
| S13b | I | 2 |
| S14 | I | 3.5 |
| S15 | I | 5.5 |
| S16 | I | 2 |
| S17 | X-read | 1.5 |
| S18 | n/a | n/a |
| S23 | n/a | n/a |
| S24 | n/a | n/a |
| S25 | n/a | n/a |
| Q28a | n/a | n/a |
| Q29a | n/a | n/a |
| Q36 | X-read | 6.5 |
| Q37 | X-read | 7 |
| M0.1 | n/a | n/a |
| M0.2 | n/a | n/a |
| M0.3 | n/a | n/a |
| M0.4 | n/a | n/a |
| M0.5 | n/a | n/a |
| M0.6a | n/a | n/a |
| M0.6b | n/a | n/a |
| c1 | n/a | n/a |
| c2 | I | 3 |
| c3 | I | 6 |
| c4 | I | 3 |
| M0.6d | I | 3 |
| e1 | n/a | n/a |
| e2 | n/a | n/a |
| e3 | I | 4 |
| e4 | I | 5 |
| e5 | I | 7 |
| M0.6f | I | 12 |
| M0.6g | I | 15 |
| M0.6h | I | 6 |
| M0.7 | I | 3 |
| M0.8a | n/a | n/a |
| M0.8b | I | 11 |
| M0.8d | X-authored | 6.5 |
| M0.9 | I | 4.5 |
| M0.10 | I | 2 |
| M0.11 | I | 6 |
| M0.12 | X-authored | 4.5 |
| M0.13 | I | 5 |
| M0.14 | I | 12 |
| M0.15 | I | 5 |
| M0.16 | I | 12 |
| M0.17 | I | 10.5 |
| M0.18 | n/a | n/a |
| M0.19 | I | 2.5 |
| M1.1 | X-read | 2 |
| M1.1a | X-read | 2 |
| M1.1b | I | 1.2 |
| M1.4′ | I | 6 |
| M1.5 | X-read | 3.5 |
| M1.8a | n/a | n/a |
| M1.9 | I | 12.5 |
| M3.1 | I | 18 |
| M3.3 | I | 18 |
| M3.4c-i | X-authored | 7 |
| M3.6a | I | 5 |
| M4.1 | X-read | 1.5 |
| M4.1a | X-read | 2 |
| M4.1b | I | 1.2 |
| M4.2a | n/a | n/a |
| M6.0a | X-read | 2 |
| M6.1a | I | 6 |
| R1a | n/a | n/a |
| R1c-i | I | 3 |
| Initial check/emit/FAST tooling | n/a | n/a |
| I0 | n/a | n/a |
| I2 | I | 2.5 |
| I3 | X-read | 1.5 |
| I4 | I | 2 |
| I5 | X-read | 2 |
| I6 | X-read | 1.5 |
| I7 | I | 1.5 |
| I8 | I | 1.5 |
| I9 | n/a | n/a |
| I10 | n/a | n/a |
| I11 | n/a | n/a |
| I12 | n/a | n/a |
| I13 | n/a | n/a |
| I14 | n/a | n/a |
| I16 | n/a | n/a |

#### The agent-parallel series

One row per completed item marked `agent-parallel`, using the [calibration record](#calibration-record)'s columns and conventions. Actuals come from item cells. `n/a` in both columns excludes an item whose original estimate or actual is unavailable, whose estimate and actual cover different scopes, or whose timing is a non-exclusive recovery-window bound. Each item's completion note owns the exclusion reason and any retained estimate. K-96 checks membership in both directions and derives this series' fit separately.

| Item | Pool | Estimate |
| --- | --- | --- |
| S6a | I | 3 |
| S19 | n/a | n/a |
| S20 | n/a | n/a |
| S21 | n/a | n/a |
| S22 | n/a | n/a |
| S26 | I | 5 |
| S27 | n/a | n/a |
| S28 | n/a | n/a |
| S29 | n/a | n/a |
| S30 | n/a | n/a |
| S31a | n/a | n/a |
| S31b | n/a | n/a |
| S31c | n/a | n/a |
| S31d | n/a | n/a |
| Q1 | I | 7.5 |
| Q2a | X-authored | 10 |
| Q2c | n/a | n/a |
| Q3a | X-read | 8 |
| Q3c | n/a | n/a |
| Q4a | X-read | 9 |
| Q5a | I | 7 |
| Q6a | n/a | n/a |
| Q11 | I | 6 |
| Q12 | X-read | 10 |
| Q13 | X-read | 14.5 |
| Q14 | I | 5 |
| Q15 | X-authored | 16 |
| Q16 | I | 7 |
| Q17 | I | 9 |
| Q18 | n/a | n/a |
| Q19a | n/a | n/a |
| Q19b | n/a | n/a |
| Q20a | I | 6 |
| Q21a | n/a | n/a |
| Q21b | n/a | n/a |
| Q22a | X-authored | 8 |
| Q22b | X-authored | 10 |
| Q22c | X-authored | 12 |
| Q22d | X-authored | 10 |
| Q22f | I | 6 |
| Q22g | X-authored | 12 |
| Q23a | n/a | n/a |
| Q23b | I | 12 |
| Q23c | X-authored | 12 |
| Q23e | X-read | 10 |
| Q23f | I | 8 |
| Q24a | I | 16 |
| Q26 | X-read | 12 |
| Q27a | I | 7 |
| Q27b | I | 6 |
| Q27c | X-authored | 8 |
| Q30a | X-authored | 24 |
| Q32a | X-authored | 24 |
| Q34a | I | 12 |
| Q34b | I | 36 |
| Q34c-i | n/a | n/a |
| Q34i-i | n/a | n/a |
| Q35a | n/a | n/a |
| Q35c | n/a | n/a |
| Q35e | X-read | 14 |
| Q35f | I | 18 |
| Q35g | X-authored | 5.5 |
| Q35h | X-read | 6 |
| Q35i | X-authored | 8 |
| Q35j | n/a | n/a |
| Q35m | n/a | n/a |
| Q38a | I | 3 |
| Q38b | I | 5 |
| Q38c | I | 8 |
| Q38d | I | 6.5 |
| Q38e | I | 6 |
| Q38f | I | 10 |
| Q38g | I | 5 |
| Q38h | I | 15 |
| Q38i | I | 10 |
| Q38j | I | 5 |
| Q38k | I | 3 |
| Q38l | I | 9.5 |
| Q40 | n/a | n/a |
| Q41 | n/a | n/a |
| Q42 | n/a | n/a |
| Q46a | n/a | n/a |
| Q46c | n/a | n/a |
| Q49c | X-authored | 11 |
| M0.20 | n/a | n/a |
| M1.2a | X-read | 4 |
| M1.2b | n/a | n/a |
| M1.2g-i | X-authored | 1.5 |
| M1.2g-ii | n/a | n/a |
| M1.2c | n/a | n/a |
| M1.2d-i | X-read | 1.5 |
| M1.2d-ii | n/a | n/a |
| M1.2e-i | X-authored | 1.5 |
| M1.2e-ii | n/a | n/a |
| M1.2f | n/a | n/a |
| M1.6 | X-read | 18.5 |
| M1.7 | n/a | n/a |
| M3.2 | I | 22.5 |
| M3.4a | n/a | n/a |
| M3.4c-ii | n/a | n/a |
| M3.4d | n/a | n/a |
| M3.4b | n/a | n/a |
| M3.5a | n/a | n/a |
| M3.5b | n/a | n/a |
| M4.2b | I | 11.5 |
| M4.3 | I | 9 |
| M4.4a | n/a | n/a |
| M4.4b-i | n/a | n/a |
| M5.1 | I | 21.5 |
| M5.2 | I | 14 |
| M5.3a | I | 2 |
| M5.3b | I | 2 |
| M5.3c | I | 3 |
| M5.5 | X-authored | 20 |
| M6.0b | X-authored | 16 |
| M6.1b-i | n/a | n/a |
| M6.1b-iii | n/a | n/a |
| M6.1b-iv | X-authored | 3.5 |
| M6.2a | I | 8 |
| M6.2b-i | n/a | n/a |
| M6.3a | X-authored | 6 |
| M6.4 | I | 9 |
| M6.5a | X-authored | 14 |
| M7.1a-i | n/a | n/a |
| M7.1e | n/a | n/a |
| M7.1f | n/a | n/a |
| R4 | X-authored | 20 |
| Post-M10 | I | 6 |
| Post-M10a-i | n/a | n/a |
| Post-M10b-i | n/a | n/a |
| Post-M10c-i | n/a | n/a |
| Post-M10d-i | n/a | n/a |
| S6-i | n/a | n/a |
| Q9-i | n/a | n/a |
| Q28b-i | n/a | n/a |
| Q32b-i | n/a | n/a |
| Q32c-i | n/a | n/a |
| Q33-i | n/a | n/a |
| Q34c-ii-a | I | 10 |
| Q34d-i | n/a | n/a |
| Q34e-i | n/a | n/a |
| Q34f-i | n/a | n/a |
| Q41a-i | n/a | n/a |
| Q42a-i | n/a | n/a |
| Q42b-i | n/a | n/a |
| Q42c-i | n/a | n/a |
| Q44-i | n/a | n/a |
| Q47-i | n/a | n/a |
| M1.10-i | n/a | n/a |
| M4.4b-ii-a | X-authored | 1.1 |
| M4.4b-ii-c | X-authored | 0.3 |
| M5.3d-i | n/a | n/a |
| M5.4-i | n/a | n/a |
| M6.2c-i | n/a | n/a |
| M6.3b-i | n/a | n/a |
| M6.5b-i | n/a | n/a |
| M6.6-i | n/a | n/a |
| M6.7-i | n/a | n/a |
| M6.8-i | n/a | n/a |
| M6.9a-i | n/a | n/a |
| M6.9b-i | n/a | n/a |
| M6.9c-i | n/a | n/a |
| M6.10-i | n/a | n/a |
| I15 | n/a | n/a |
| I17 | n/a | n/a |
| Q49f-i | I | 3 |
| M5.3d-ii-b-i | I | 0.5 |
| M7.1d-ii-a | I | 1 |
| M5.3d-ii-b-ii-a | I | 0.4 |
| Q49f-ii-a | I | 1.5 |
| M7.1b-ii-a | I | 0.5 |
| Q10-i | I | 3 |
| U-26-i | X-authored | 4 |
| Q49e-iii | X-authored | 11 |
| Q50a-i | I | 5 |
| Q50g-i | n/a | n/a |
| Q50b-i | X-authored | 6 |
| Q50d-i | n/a | n/a |
| Q50e-i | X-authored | 6 |
| Q50e-ii | X-authored | 5 |
| Q50g-ii-a | X-authored | 3 |
| Q50h-i | n/a | n/a |
| Q50i-i | X-authored | 6 |
| Q48g-i | X-authored | 3 |
| Q49b-i | X-authored | 4 |
| Q50b-ii-a | X-authored | 6 |
| Q50f-i | X-authored | 8 |
| Q50i-ii-a | X-authored | 8 |
| Q50j-i | X-authored | 8 |
| Q50j-ii | X-authored | 4 |
| M6.2b-0a-i | X-authored | 4 |
| Q34g-i-a | n/a | n/a |
| R1d-i | I | 1.5 |
| R1d-ii-a | n/a | n/a |
| R2b | I | 3 |
| R2c | n/a | n/a |
| R1c-ii-c | X-authored | 1.5 |
| R3a | I | 2 |
| Q44-iii | I | 1 |
| M7.1a-iv | I | 1.5 |
| M7.1d-ii-c | I | 1 |
| R1c-ii-d | X-authored | 1.5 |
| M6.2b-0a-iii | X-authored | 8 |
| M7.1a-v | I | 1 |
| R1c-ii-e | X-authored | 1.5 |
| Q44-iv | n/a | n/a |
| M7.1d-ii-d | n/a | n/a |
| R1b-i | n/a | n/a |
| R1b-ii | n/a | n/a |
| M5.3d-ii-b-ii-c | n/a | n/a |
| Q44-v | n/a | n/a |
| M7.1a-vi | I | 1 |
| M7.1b-ii-c | n/a | n/a |
| M7.1d-ii-e | I | 0.5 |
| M7.3a | n/a | n/a |
| R2e | n/a | n/a |
| Q44-vi | n/a | n/a |
| M7.1d-ii-f | n/a | n/a |
| R1b-iv | n/a | n/a |
| R2f | n/a | n/a |
| M7.1d-ii-g | n/a | n/a |
| R1b-v | n/a | n/a |
| R1c-ii-f | n/a | n/a |
| Q44-vii | n/a | n/a |
| M7.1d-ii-h | n/a | n/a |
| Q44-viii | n/a | n/a |
| M7.1b-ii-d | n/a | n/a |
| R1b-vi | n/a | n/a |
| Q2d | n/a | n/a |
| Q3d | n/a | n/a |
| Q44-ix | n/a | n/a |
| M7.1d-ii-i | n/a | n/a |
| M7.1d-ii-j | n/a | n/a |
| R1b-vii | n/a | n/a |
| M6.2b-0a-iv | n/a | n/a |
| M7.1g | X-authored | 6 |
| M7.1h | X-authored | 5 |
| M7.2a | n/a | n/a |
| M7.3c | n/a | n/a |
| R1b-viii | n/a | n/a |
| Q44-x | n/a | n/a |
| R1b-ix | n/a | n/a |
| R1b-x | n/a | n/a |
| M7.1d-ii-k | n/a | n/a |
| M7.1i | X-authored | 8 |
| M7.1j | X-authored | 6 |
| M7.3d | I | 4 |
| M5.3d-ii-b-ii-d | n/a | n/a |
| M7.1d-ii-l | n/a | n/a |
| M7.1k | I | 5 |
| R1b-xi | n/a | n/a |
| M5.3d-ii-b-ii-e | n/a | n/a |
| R1b-xii | n/a | n/a |
| M7.1l | I | 5 |
| M7.1m | I | 4 |
| Q34c-ii-c | n/a | n/a |
| Q34c-ii-d | n/a | n/a |
| M7.1b-ii-e | n/a | n/a |
| M7.1d-ii-m | n/a | n/a |
| M7.1d-ii-n | n/a | n/a |
| Q44-xi | n/a | n/a |
| R1b-xiii | n/a | n/a |
| M7.1n | I | 6 |
| M7.1o | I | 5 |
| R1b-xiv | n/a | n/a |
| Q44-xii | n/a | n/a |

## Static-memory research

Q5 owns placement, Q4 inference demand, Q6 memory topology, Q8 measured
bottlenecks, Q22 assurance boundaries and Q10 product decisions. Reuse their
artifacts and return findings to those owners. The work below remains open.
[Accepted research and replay evidence](docs/implementation/completion-log.md#static-memory-research) · [Capacity-refusal walkthrough](docs/implementation/static-memory/experiments.md#walkthrough-three-kinds-of-unavailable-capacity)

- **Build the capacity corpus from the real roster.** Use Q5's exporter to bind per-component extents, demand envelopes, revisions, manifests and cost assumptions. Cover parsers, sessions, rings, saved state, frame pipelines and inference. Keep the synthetic crossing-lifetime, adversarial-size, teardown and delayed-completion cases labeled as witnesses. [Corpus contract and exporter bridge](docs/implementation/static-memory/corpus.md) · [Size, alignment and arena refusals](docs/implementation/static-memory/corpus.md#geometric-fit-and-typed-refusals)
- **Connect the byte ledger to target telemetry.** Extract compiled-service costs and derive charges from artifacts. Report payload, reserved span, disjoint overhead charges, occupancy, retired bytes awaiting reuse, largest usable extent and typed refusals by owner, arena and mode. Preserve labels and compare equivalent services separately from changed contracts. [Byte ledger](docs/implementation/static-memory/corpus.md)
- **Benchmark coupled offline search.** Compare deterministic heuristics and coupled search with existing enumeration and exact oracles. Report best feasible span, proved lower bound, gap, build time and reproducibility. Retain the standing plan on timeout or no improvement. The comparison must justify any new dependency before its license review. Q5b owns actual roster and target constraints. [Scaling evidence](docs/implementation/static-memory/scaling.md)
- **Refine lifetime and representation transformations.** Compare lexical regions, bounded phases and selected non-lexical release. Compile contiguous and bounded-chunk variants, prove result equivalence and account for aliasing, narrowing, descriptors, vectorization and DMA staging. Attribute gains to reduced live data or improved placement. The functional proof supplies the reference for emitted-code, authority and DMA refinement. [Frame-service experiment](docs/implementation/static-memory/transformations.md) · [Functional equivalence](proofs/StaticMemoryService.v)
- **Measure the work cost of saving bytes.** Generate rematerialization, tiling and fusion variants. The same service must fit its original deadlines, memory classes and power constraints in the admitted image. Measure target worst-case execution, traffic, zeroization, image size and power. [Transformation frontier](docs/implementation/static-memory/transformations.md) · [Instruction census](docs/implementation/static-memory/census.md)
  - Use the [interpreter controls](docs/implementation/static-memory/transformations.md#intermediate-storage-comparison) to separate smaller reservations from eliminated transfers. Q4b and Q8 still need the [target comparison](docs/performance/intermediate-placement.md#evidence-and-decision) under the composed grants.
- **Qualify reclamation and capacity together.** Derive worst-case retirement envelopes and full release-to-reuse bounds for actual holders, deadlines and service rates. Cover saved registers, grant loans, stalled endpoints, restart storms and stale capabilities behind the sweep cursor. Compare quarantine bytes and availability across fixed sweep schedules under Q22's boundary. [Schedule comparison](docs/implementation/static-memory/reclamation.md) · [Adversarial envelope](docs/implementation/static-memory/envelope.md) · [Receipt walkthrough](docs/implementation/static-memory/reclamation.md#receipt-walkthrough)
- **Resolve the structural questions.** Extend the laminar and restricted-lifetime results to source lifetimes and general replay. Determine parameterized complexity under additional constraints and publish refutations with minimal witnesses. [Mechanized laminar result](docs/implementation/static-memory/baseline.md#mechanized-statement) · [Deletion parameter](docs/implementation/static-memory/structure.md)
- **Isolate one architecture experiment after measuring its baseline limitation.** Select public phase reuse, typed relocation or capacity lending. Record changed assumptions and prove authority, timing and information-flow claims. Reject unbounded pauses, hidden reserves and unreconciled exclusions. Current admission excludes cross-owner lending. [Public-phase model](docs/implementation/static-memory/phases.md) · [Two-run lending model](docs/implementation/static-memory/lending.md)
- **Compare at composition scope.** Use Q5b and the product gate on M7.1's real roster, compiled service contracts and qualified resource inputs. Hold the functional contract fixed, report additional admitted workloads and all resource and exhaustion effects, and expose weakened promises. Ablate packing, lifetime changes, segmentation and reclamation to avoid double counting.
- **Publish the reproducible artifact and disposition.** Include definitions, proofs, generators, minimized counterexamples, checker inputs, search settings and measurements. Label peer-reviewed results, preprints, conjectures and measured outcomes. Obtain external review and publish the remaining refinements and product comparison. Any register amendment needs a replacement theorem or measured contract. [Artifact inventory](docs/implementation/static-memory/artifact.md) · [Replay guide](docs/implementation/static-memory/experiments.md)

## Coverage-preserving tooling retirement

The [completion log](docs/implementation/completion-log.md#tooling-maintenance)
records the completed migrations.

- **Rocq context workaround. Status: conditional. Start:** a qualified prover-lock
  move carrying the merged checker fix described by the
  [opam adoption contract](tools/opam/README.md#merged-checker-and-printer-improvements).
  **Owns:** comparison of native admitted-library context output with the current
  extra admitted-root cover pass, then removal of that pass when equivalent.
  **Check:** genuine hidden axioms, admission accounting and existing negative
  controls retain their decisions; sealed-field queries, complete census and
  recursive kernel checking retain their separate obligations. The current
  production prover and workaround stay in place until qualification passes.

The [performance contract](tools/performance.md) owns equivalent-work measurements.
Prioritize measured mutation-test and census-replay costs through their existing
owners. Optional model-build and live-session tools remain optional until their
own qualification and end-to-end measurements justify a change of default.

## Dependency review implementation

The dependency review starts at `ff192beee8296c41ddca6fbeeb2320129dc495cc`.
Keep the emulator libraries, the separate compatible opam switches and the
independent comparison instruments at their existing assurance boundaries.

- **Sail evidence and build profiles. Start:** the model build assurance
  contract and hosted solver cache policy. **Owns:** pinned Z3 in the model
  evidence path, identity-bound local build and property memos, and a
  generator-only CMake profile for `model emit` and `model rocq`. **Check:**
  missing, changed and unlabelled solver contexts cannot seed evidence; exact
  contexts reuse memos. Source-only configuration works offline without the
  emulator archives or test corpus and preserves emitted bytes, identities,
  and acceptance of the ordinary model build. **Join:** cold model and RTL CI
  and the hosted Sail emitter comparison.
- **Emulator and oracle distribution. Start:** the hosted model snapshot and
  the locked Wasm oracle. **Owns:** dynamic system GMP by default for standalone
  builds, retirement or equivalent qualification of inherited binary packaging,
  and the reviewed [Node LTS pin and archive identities](tools/wasm-oracle/node.sh). **Check:** the
  maintained packaging route retains the snapshot's notice and library checks;
  the explicit static build is confined to development. Node archive identities
  match the release's own manifest and the oracle's positive and refusal
  controls retain their outcomes. **Join:** hosted snapshot and native oracle.
- **Guest provisioning and host shell checks. Start:** the existing Guest CI
  bootstrap, boot-target cache consumers and actionlint. **Owns:** selected
  toolchains and shared cache layers by consumer, exact reviewed opam repository
  metadata in installation and cache identity, and pinned ShellCheck for workflow
  shell blocks and maintained scripts. **Check:** model retains Sail, Z3 and Rocq;
  RTL retains Sail, Z3 and Verilator; proof and boot routes receive their needed
  tools. Cold installs refuse unexpected metadata and cache identity changes with
  its input; hosted boot cache restores still have a verified fallback. Shell
  lint covers workflow blocks and scripts with the reviewed binary. **Join:**
  Host CI, every cold Guest lane and boot target workflows.
- **Rust-only schema qualification. Start:** the shared validator, native census
  and [conditional-reference fix in the locked wheel](docs/implementation/upstream-prs.md#upstream-60).
  **Owns:** qualify published `jsonschema-rs` wheels against the Python oracle
  under the [release cooldown](tools/README.md#running-them). Keep authored-schema
  duplicate-key refusal and offline resolution. **Check:** preserve each caller's
  acceptance, local reference behavior and diagnostic paths. In the
  [hosted performance workflow](.github/workflows/guardrail-performance.yml),
  compare the complete bound adapter with its Python validator on identical
  inputs. Check decisions and ordered diagnostics before reporting separate
  timings for acceptance, rejection and each fallback path.
  The [published wheel](tools/jsonschema-rs.md#published-wheel-evidence)
  carries the fix. Remove `jsonschema` only after Rust-only validation meets
  the existing caller and census contracts. **Join:** focused controls, Host CI and the
  hosted comparison on unchanged inputs. Verify the offline census validator
  accepts whole-valued floats for integer fields and retains parity through
  [full hosted replay and corruption controls](#native-sail-census-validation).
- **Dependency inventory and release evidence. Start:** the exact dependency
  owners, release receipt formats and R-13-029. **Owns:** generated release SBOM
  binding and proof-artifact verification, recurring exact-lock advisory reports,
  one Sail release archive owner, and retirement of unused default hook, proof
  root and struck-emulator checkout dependencies. **Check:** manifests bind the
  actual released set, reject missing or changed SBOM/proof bytes, and distinguish
  report failures and unsupported environments from clean advisory results.
  Existing local links and qualified proof consumers retain their checks.
  Historical source identities remain available. **Join:** focused controls and
  hosted release, dependency report and affected model/proof checks.

The [upstream adoption tracker](docs/implementation/upstream-prs.md) governs
changes that need consumer qualification. The proof lock selects [Rocq 9.3.1](tools/opam/README.md#rocq-dependency-refresh). The locked Sail
release remains the baseline for the SystemVerilog signedness comparison, and
the LSP retains its dependency-refresh patch pending the symlink-retarget
control. The Sail-RISC-V comparison pin carries no resolution of the open
vector-memory ordering question. [Rocq backports](docs/implementation/upstream-prs.md#upstream-r-2) ·
[Sail SystemVerilog emitter](docs/implementation/upstream-prs.md#upstream-42) ·
[Sail LSP](docs/implementation/upstream-prs.md#upstream-2) ·
[Sail-RISC-V vector memory](docs/implementation/upstream-prs.md#upstream-33)

The integrator owns shared dependency licence records, derived views and the
settled local validation handoff. Hosted, cold and performance acceptance
remains user-managed under the [validation handoff](AGENTS.md#tool-execution-and-validation).

Local implementation has landed. Matching verified Z3 memo inputs produced
identical C++, headers and schema in both model profiles. The native Wasm
runtime controls and offline Rocq emission passed. The
[schema engine decision](docs/implementation/completion-log.md#schema-engine-selection)
records the reviewed split. The dependency handoff records the remaining hosted
and release acceptance checks.

### Dependency consolidation and qualification

The [ARM64 dependency comparisons](docs/implementation/retained-evidence/dependencies-20261227/arm64/manifest.json),
SHA256 `35ad8d170060db76fe053c6fe82175511f4d956e7179a965bd6107da81f47620`,
cover the qualified CertiRocq lock on a private installation. The import
resumed after archive recovery. The demo, IPC and widened-mask consumers
passed kernel conversion and recursive checking. Every local declaration
was closed. The dependency axioms are recorded separately. Node, Wasmtime
and the focused purecap simulator agreed on both vectors, including the sole
failure at position 40. Both crossed comparisons and every single-position
corruption were detected for each engine against the target.

Both [Rocq compiler builds](docs/implementation/contained-compiler-port-decisions.md#q45-contained-compiler-candidate)
matched the previous compiler's IPC assembly and images. The ordinary and
perturbed seed-1 programs and the 270-argument pair matched on traces.

[Combined qualification](https://github.com/symbiogenesis/FreeHold/actions/runs/52224590044)
passed on `41b52483276dd34511fc2bfb47cef31d03b70a76`, attempt 1.
The [Hosted and private dependency checks](docs/implementation/retained-evidence/dependencies-52224590044-1/manifest.json),
SHA256 `db83afd63fd7e3154d62fcb627af33f2108016008fe33284c432d36e91e2775b`,
bind the review, ARM64 model snapshot inventory, paired timings, private
comparisons, independent HELLO receipts and firmware restaging. The original
review and executable snapshot archives stay in native storage. Both private
comparisons matched the hosted Wasm modules and both engines on every IPC
observation. The candidate switch reproduced its frozen export. Both HELLO
runs reproduced the Q39 client, trace and fault controls. Q45 build 1
reproduced the [firmware rehearsal](docs/implementation/contained-compiler-port-decisions.md#firmware-restaging-rehearsal)
without changing assembly or signed images.

The native oracle defaults to Wasmtime. The [timing samples](tools/wasm-oracle/README.md#hosted-oracle-qualification)
show higher command latency on both architectures. Node remains the
comparison engine. The [adopted switches](tools/opam/README.md#rocq-dependency-refresh)
use Rocq 9.3.1 for proofs, replay, QuickChick and the contained compiler.
CertiRocq retains its production snapshot. [Sail bulk reads](docs/implementation/upstream-prs.md#upstream-6)
remain gated on upstream acceptance and model revalidation.

Production validation at `69391e42bb8885a53cba0f85e9d09837f54bf0f9` passed
[Host CI](https://github.com/symbiogenesis/FreeHold/actions/runs/52252814739),
[all three cold Guest lanes](https://github.com/symbiogenesis/FreeHold/actions/runs/52252835352),
[Sail support and Fiat replay](https://github.com/symbiogenesis/FreeHold/actions/runs/52252842230),
[Wasm on both architectures and Docker](https://github.com/symbiogenesis/FreeHold/actions/runs/52252849008),
[QuickChick](https://github.com/symbiogenesis/FreeHold/actions/runs/52252854163)
and [boot crypto](https://github.com/symbiogenesis/FreeHold/actions/runs/52252814742)
on attempt 1. Q45-ii still requires the complete [boot-chain campaign](docs/implementation/contracts/boot-handoff.md#914-hosted-execution).
The [first attempt](https://github.com/symbiogenesis/FreeHold/actions/runs/52252814803)
recorded four skipped watchdog pets in each release case. Recheck all cases
with the [revised emulator clock](docs/implementation/contracts/boot-handoff.md#910-watchdog-and-reset-observations).
Restaging preserved all five chain streams and six signed images.

- **Model checks. Start** from the hosted model hook selection and K-118.
  **Owns** the model hook configuration, shared preparation driver, workflow,
  review inventory and locked Linux wheels. **Check** the same paths, advisory
  spelling status, fatal tool failures, formatting refusals and clean second
  run. Compare standalone Oxfmt with the pinned formatter on Markdown, YAML
  and commented JSON, preserving comments and accepted bytes. Verify archive
  and executable identities on both hosted architectures. **Join** Host CI and
  equivalent-work timing. **Execute** retire redundant wrapper builds separately
  and replace npm only after parity or explicit review of every difference.
- **Tool identities. Start** from the locked Guest repositories, instrument
  and CertiRocq recipes and Verilator install receipt. **Owns** bootstrap and
  cache verification. **Check** reject different metadata and missing or
  changed driver and binary bytes before reuse. **Join** cold Guest, instrument
  and native oracle qualification. **Execute** share the frozen repository
  client, keep incompatible switches separate and preserve the exact legacy
  lock boundary until a fresh export qualifies.
- **Reader and inventory coverage. Start** from the shared JSON reader and
  development inventory. **Owns** JSONC readers, K-118 and dependency-audit.
  **Check** reject duplicate names including nested and escaped equivalents,
  detect unreviewed transitive packages and bind action, hook, binary and
  incorporated source identities or record specific gaps. **Join** Host CI and
  the advisory report. **Execute** reuse authoritative manifests and keep
  advisory coverage distinct from release contents.
- **Wasm runner trial. Start** from the scalar, vector and imported-memory
  controls. **Owns** the locked native Wasmtime runner and Node comparison
  path. **Check** bound resource use, reject traps, malformed values, cycles,
  memory violations and unintended writes. **Join** both Linux architectures,
  the [complete vector experiment](tools/wasm-oracle/README.md#the-purecap-counterpart-ipc_oraclec-m12f)
  with fresh producer identities and the application host controls.
  **Execute** keep Node as the independent reference for positive, crossed,
  first-failure and corruption controls.
- **Emulator dependencies. Start** from the locked Sail runtime and emulator
  build. **Owns** memory dump and debugger dependency selection. **Check**
  preserve dump bytes across boundaries and partial tails, refusal behavior,
  debugger builds and dependency receipts. **Join** hosted model and snapshot
  validation and equivalent-work timings. **Execute** qualify bulk reads only
  where the runtime supports them and omit debugger headers only for builds
  that can exclude the debugger. Keep fallbacks for supported configurations.

Keep prover adoption with [Q45](#12-build-order-milestones-and-execution-state)
and the [Rocq qualification procedure](tools/opam/README.md#rocq-dependency-refresh).
The [schema comparison](#dependency-review-implementation) and
[census controls](#native-sail-census-validation) govern validator changes.

## Shared decisions and proof reuse

The [kernel specification](docs/spec.md#r-07-032) separates frame admission,
member dispatch and production placement. Co-review retains the tenancy modes,
timing bounds, clearing and activation rules. Production isolation remains due.

Q22e's phase fixtures and independent references pass with one schedule decode
and predecessor links. Seeded decisions and CLI reports agree with the baseline
apart from implementation identities. The focused custody and witness harnesses
and mutation controls pass with one policy scan per verdict, preserving refusal
order, session effects, wire bytes and digest separation.

Under the [proof preservation boundary](docs/implementation/contracts/proof-structure.md#preservation-boundary),
focused Rocq readings of ExecutableIndex and DeviceRegisters agree on all
existing declarations. The new branch and root lemmas are closed under the
global context. An accessor with a shifted field fails compilation.
The `simplify-frames-3fe741d` handoff retains Host CI, cold Guest CI, the full
reading comparison against `3fe741dea`, target qualification and matched
[hosted cost comparisons](tools/performance.md).

## Tool-library simplifications

The [completion log](docs/implementation/completion-log.md#markdown-validator-installation)
records the accepted library changes. Host CI retains Linux validator installation
permission and native lock controls.

### Dependency API maintenance

The tooling and emulator use the supported library interfaces for loading,
validation and exact integer conversion. [Adapter checks and limits](docs/implementation/completion-log.md#dependency-api-maintenance)

### Python validation consistency

The document readers share parsed locations, and proof citations use a separate
identifier grammar. [Validation evidence](docs/implementation/completion-log.md#python-validation-consistency)

### Boot observation and commit trace identity

- **Boot observation. Start:** the two run paths in `vos/cli/boot.py` and
  `vos/fixed_boot.py` and the [boot roster contract](docs/implementation/contracts/boot-roster.md).
  **Owns:** neutral ELF load decoding and executable-word lookup, with one
  staging and launch implementation after each command validates its inputs.
  **Check:** preserve accepted load shapes, permissions, the selected entry,
  ordered findings, process arguments, report and digest formats, both staged
  comparisons, original-input revalidation and clean-only refresh. Run focused
  boot and copy-observer controls. **Join:** the existing roster and fixed
  package binding paths. **Execute:** reuse the streaming boot observer and keep
  each caller's validation policy explicit.
- **Commit trace identity. Start:** `vos/trace.py` and the boot and copy
  observers. **Owns:** one incremental normalized digest and record count,
  reused by materialized and streaming callers. **Check:** preserve the exact
  accepted record population, normalization and separator bytes, empty and
  partial stream behavior, full and truncated digests, and ordered observer
  findings. Exercise trace, boot and copy controls. **Join:** the existing raw
  envelope checks and observation schemas. **Execute:** move hashing into the
  trace library and stream digest-only consumers without an intermediate list.
Both boot commands share staged observation. The commit-trace library owns
incremental fingerprints. Focused Windows controls cover boot, image and trace
behavior.

Join the settled batch through focused checks, typecheck and the local validation
handoff. Keep paired hosted timing and peak-memory comparisons for changed trace
and observation paths pending under the [performance contract](tools/performance.md).

### Shared validation and artifact readers

- **CI dispatch and campaign setup. Start:** the instrument and boot target
  workflows and [CI failure-prevention contract](tools/ci/failure-prevention.md).
  **Owns:** shared exact-revision validation from the dispatch revision and
  equivalent boot campaign setup. **Check:** preserve checkout verification
  ordering, SHA and ancestry refusals, requested-ancestor support, permission
  and cache boundaries, jobs, matrices, timeouts, artifacts and final verdicts.
  **Join:** the existing trusted instrument and target Sail setup checkouts and
  the hosted workflow checks. **Execute:** remove repeated verified steps where
  the trusted source is already available and replay the focused workflow
  controls. Paired hosted runs compare equivalent preparation work.
- **Copy trace fingerprints. Start:** the existing commit-trace identity item
  and the live envelope, standalone client and ring readers. **Owns:** use of
  the incremental fingerprint with each reader's acceptance logic intact.
  **Check:** preserve raw-log binding, full and short digests, record counts,
  malformed and truncated refusals, findings order and report fields. **Join:**
  existing trace and copy controls and paired hosted timing and peak RSS.
  **Execute:** consume ordered records directly where no later caller needs the
  population materialized.
- **Block register projections. Start:** the [block-device contract](interfaces/block-device-contract.md#register-layout)
  and the modeled MMIO layout declaration. **Owns:** generated block register
  address and access cells and use of the existing generated RTL offsets.
  **Check:** preserve all register values, widths, accesses, RTL elaboration,
  model correspondence, owner-drift refusals and independent device and
  persistence behavior. **Join:** K-88, device and RTL consumers, and the pinned
  UART owner. **Execute:** retire the Markdown address reader once both
  projections derive from the checked layout and retain modeled geometry bounds.
- **Rocq source admission before compilation. Start:** the proof gate and
  baseline reading's five precompile refusals. **Owns:** one ordered rule set.
  **Check:** preserve the proof gate's first finding and baseline reading's
  complete findings and truncation, with no extra scans in the ordinary gate.
  **Join:** focused proof-tool controls and hosted proof acceptance. **Execute:**
  exercise clean, single-refusal and combined-refusal sources through the
  existing callers while retaining their subsequent audits.

The instrument route and both campaign planners use the trusted dispatch
revision guard. The boot campaigns share the timeout planner and timed model
build step, with verification kept inline in jobs that only have the requested
checkout. The target campaign uses the
[accepted shared receipt and compilation support](docs/implementation/completion-log.md#full-model-target-receipt-binding).

Copy observers share the incremental fingerprint. The retained extended trace
reproduces its recorded count, digest and trap results against the predecessor.
The checked MMIO layout generates the block contract table and supplies the RTL
offsets. The block authority corpus changes only its contract hash comment.
Both proof tools share the ordered precompile policy and preserve their
diagnostic limits. Composition source bindings and projections are regenerated.
The checker publishes their repairs in dependency order after applying repaired
owner bytes. Projection-only repairs reuse the checked emission.

Focused behavioral controls and workflow lint pass locally. The
`simplify-wins-7dc7e7c` handoff records hosted validation, target campaign
execution, pinned RTL device and persistence runs, and paired timing and peak
memory checks as pending. Q2b records the selected comparison path and the
missing source transport and machine-law inputs in its own cell.

### Repeated validation work

Five native C mutation suites share the support-object builder and mutation
execution loop. RVFI carry selects witnesses before constructing the sampled
mutations, and the width and device checks share the Verilator execution path.
HoldFast reads exact Git object maps in bounded batches. Historical kernel-clock
evidence binds its producing driver, and both roster measurement commands share
ordered input snapshots.
[Local evidence](docs/implementation/completion-log.md#repeated-validation-work)

Retained-archive scans share the worker budget and immutable matcher plan,
stop speculative submissions once complete serial replay is required, and
retain integrity and exact-reading fallbacks. Retained-evidence joins discard
ordinary payloads after hashing and reuse resolved bundle roots. Model
dependency preparation hashes members during the first forward archive walk.
[Local evidence](docs/implementation/completion-log.md#validation-work-and-memory-reduction)

Proof headers reuse exact-source citations, RVFI transport changes only the
sampled row, placement identities share immutable clauses, and model corpus
discovery classifies entries in linear work before sorting.
[Local evidence](docs/implementation/completion-log.md#validation-input-reuse)

Paired hosted timing, memory, native RTL acceptance, native model dependency
preparation and full hosted validation remain pending under the
[performance contract](tools/performance.md).

### Gallina oracle failure reporting and walk completeness

The [Gallina oracle maintenance](docs/implementation/completion-log.md#gallina-oracle-diagnostics-and-walk-completeness)
closes F-626 and F-630 in the local readers and command paths. Replay of the
native QuickChick recipe remains with the instrument workflow.

## Proof structure maintenance

The [proof structure contract](docs/implementation/contracts/proof-structure.md) commissions the shared foundation, semantic checker interfaces, named conditions, geometry projection, trace replay, sequence edits, scalar lifting, NTT shapes, independent updates and dependency-ordered crypto sources. Implemented refactors provide compatibility aliases and semantic interface lemmas. Source review preserves statements, behavior and non-vacuity; hosted compilation/assumption audits decide proof acceptance. Require published-revision Host CI and all Guest lanes dispatched cold; the proof verdict remains pending. No local Rocq installation or compile verdict is available.

The contract's [further proof interfaces](docs/implementation/contracts/proof-structure.md#further-proof-interfaces) commission B-tree cases, named service/seeding conditions, codec composition, finite-roster completeness, compositional equality, support-local probability, crypto permutation laws, ordered admission verdicts, remaining shared laws and named service updates. Implemented clients use these interfaces. Source review preserves types, assumptions, behavior and refusals; native compilation, elaborated-reading comparison and proof-cost measurements remain pending. Dispatch cold Guest CI with the named base and finish without waiting. Source comparison establishes neither proof acceptance nor performance.

Candidate corrections for the [failed Guest CI proof lane](https://github.com/symbiogenesis/FreeHold/actions/runs/41165278678) address collection-alias unfolding, an explicit induction argument, geometry reduction, the last-event binder and standard-library list lifting. Butterfly proofs use scripts from the [passing revision](https://github.com/symbiogenesis/FreeHold/actions/runs/41012232758). Source comparison preserves everything outside opaque bodies. Host CI, cold Guest CI and elaborated-reading comparison remain outstanding.

The [share-domain proof reuse](docs/implementation/contracts/proof-structure.md#share-domain-proof-reuse)
retains one stronger proof and the ordinary PINI corollary. Both affected modules
compile in the locked local prover. Their existing elaborated readings agree,
with one new shared lemma closed under the global context. Cold hosted proof
acceptance, full reading comparison and cost measurements remain due.
[Local evidence](docs/implementation/completion-log.md#repeated-validation-work)

## Model build assurance

Keep the upstream-derived Sail model on CMake and Ninja. Strengthen the input
and generation boundaries without changing Sail semantics, the frozen machine
profile, imported source bytes or the resident toolchain's admission contract.

- **Start:** the existing model, dependency declarations, build receipts and
  isolated native build lanes. This contract is the entry predicate for the
  CMake, acquisition and native-identity implementation lanes.
- **Owns:** content-based Sail generator identity; verified dependency acquisition
  before configuration; an explicit offline mode that refuses missing or changed
  inputs; native compiler, header and library identity in model evidence; and
  target-scoped CMake settings with a qualified supported baseline. Existing
  dependency declarations remain the owners of URLs, versions and archive hashes.
  Keep the Python configure recipe as the shared owner of dynamic lane settings.
- **Check:** small fixtures prove that an in-place generator or library change
  with preserved timestamps invalidates generated output, unchanged identity
  preserves incremental reuse, and failed generation publishes no current stamp.
  Verify downloaded archives and extracted populations before use; missing,
  corrupted or substituted offline inputs fail before configuration can fetch.
  Bind CMake's actual compiler and native dependency population, refuse stale
  evidence, and rebuild or reject reuse when previously captured native inputs
  change even if their timestamps do not. Exercise positive and negative controls
  with focused host tests and hosted native CMake fixtures. Qualify the ordinary
  model path through Guest CI; record its verdict as pending at dispatch.
- **Limits:** identity and offline configuration do not establish independent
  bit-for-bit reproduction, OS-enforced network isolation or the checker
  bootstrap's DDC obligation. Retain those distinctions in the tool guide; do not
  add Nix, Bazel, a second model build graph or unqualified compiler hardening
  flags to satisfy this maintenance contract.
- **Join:** integrate the isolated lanes into `main`, require Host CI on Windows
  and Ubuntu, and dispatch every Guest CI lane at the settled revision through
  [the validation handoff](AGENTS.md#tool-execution-and-validation). Use cold
  installation evidence for the changed native preparation path and record any
  acceptance checks outside the hosted workflows explicitly.

## Hosted CI repair after model build assurance

Repair the reported Host and cold Guest failures at `3cb994df` without weakening
their acceptance conditions.

- **Start:** the completed run diagnostics for Host CI `41185304303` and Guest CI
  `41185452472`, the model-build contract above and the
  [portable proof workflow](docs/assurance/proof-assistance.md).
- **Owns:** the failing CMake identity control and bounded tactic-script repairs in
  `CopyRingService.v`, `HmacDrbg.v`, `JournalIndex.v` and `KernelInstance.v`, plus
  shared opaque laws in `LastEvent.v` and `ProofSupport.v` where they remove
  repeated structural reasoning from those clients. Keep application-specific
  selectors and state-update correspondence in their clients; introduce no helper
  merely to hide a fixed conjunction arity or save a tactic line.
  Downstream proof files remain consumers, not an excuse to alter their premises.
- **Check:** preserve and compare the base proof statement/definition readings;
  change no existing executable definition, theorem statement, assumption,
  dependency pin or gate. Shared laws must retain empty, selected and absent-event
  behavior and the last-event ordering distinction; clients should apply them
  rather than repeat their list induction. New helper proofs owe the same exact
  assumption audit. Record the proof workflow's bounded candidate journal, retaining
  the original budget across this helper revision. The empty-library
  control must refuse because of the missing Sail population and invalidate its
  identity, with the positive generation and reuse controls retained. Run focused
  existing controls and dispatch a cold Guest proof check for the exact settled
  revision. Source review or a pending hosted run supplies no proof-pass verdict.
- **Join:** publish only `main`, record refreshed Host and all Guest lane run
  identities and retire this repair batch's owned worktrees. The user's CI
  monitoring handoff permits finishing without waiting on hosted verdicts.

The CMake control normalizes wrapped whitespace, checks stamp invalidation independently and uses production compiler selection. Shared `LastEvent` laws relate selection presence to a boolean detector and expose positive cons; journal clients reuse them, retaining store-update induction. Other clients unfold projections before rewriting and avoid duplicate conjunction names. Source comparison preserves existing statements/definitions; new opaque laws and the `ProofSupport` dependency are reviewed. The pinned prover is unavailable locally; elaborated type/universe comparison, kernel acceptance and exact assumptions await cold Guest CI. `cmake-ci-helper-20261031` retains the source-review checkpoint and validation identities; lexical closure supplies no proof acceptance.

## Recurring CI repair

Repair the failures reported by Host CI `41610959816` and Guest CI `41579414302`
without weakening their checks.

- **Start:** the completed run logs, the model-build assurance contract, the
  [CI failure-prevention contract](tools/ci/failure-prevention.md) and the
  [portable proof workflow](docs/assurance/proof-assistance.md).
- **Owns:** the Linux local-completion fixture, the stale proof-citation mutant,
  repeated environment preparation and bounded proof-script repairs. Preserve
  native input identities, proof statements, definitions and assumptions.
- **Check:** local subprocess deadlines must coexist with forbidden CI waits;
  citation mutants must survive prose edits and refuse absent targets; repeated
  solver-path preparation must preserve an identical native environment while
  real dependency changes still invalidate it. Run focused controls and static
  analysis. Proof repairs retain the bounded journal and frozen-reading duties;
  full kernel acceptance and elaborated comparison require cold Guest CI.
- **Join:** integrate and commit on local `main`, then record full Host CI and
  cold Guest CI recommendations through the validation handoff. The user owns
  publication and hosted execution. Boot campaign runs `41601217459` and
  `41601217451` separately require freshly staged inputs with complete compiler
  provenance; historical manifests cannot supply that evidence.

The local-completion fixture now isolates subprocess timeout waits from its
application sleep guard; its focused controls pass on Windows and Linux. Solver
selection removes repeated selected-path entries before native identity capture;
environment and freshness controls pass, including Linux symlink substitution
refusal. The proof-citation mutant selects an authored requirement token outside
generated regions, with prose-edit and absent-target controls passing.
`JournalIndex.pairs_eqb_spec` has a proof-body-only equality bridge to the shared
list comparator; the reported `KernelInstance` projection repair already exists
in the local base. No pinned prover or qualified contained compiler is available
locally. Native proof closure, statement/universe comparison, assumption audits
and kernel acceptance remain pending, as do the actual CMake/GMP fixtures and
cold Guest evidence. The existing Q39 qualification dependency still blocks fresh
boot staging. The `ci-repair-20261103` fanout journal records the settled revision,
local checks, recommended validation and deferred acceptance.

## C modernization

Modernize active authored C declarations, initialization and compile-time checks within selected compiler/proof interfaces and the admitted scalar profile. Host acceptance alone does not establish CompCert/Clight target support for VST.

- **Start:** existing component contracts, the contained compiler's source-value
  and ABI contracts, and the current C build commands.
- **Owns:** active authored component C, host harnesses, C emitters and their build
  settings, plus a documented language profile. Imported sources, retained
  execution snapshots and generator-owned outputs retain their owners; regenerate
  affected outputs through those owners. Preserve wire formats, capability and
  atomic representations, integer widths, public interfaces and behavior.
- **Check:** review the active authored population and selected frontend support;
  compile affected host units with strict warnings and run existing focused
  behavioral controls. Check target-facing constructs through the selected
  frontend or bounded compiler controls. Preserve generated artifacts and refresh
  affected source bindings. No new refinement, constant-time or target-execution
  claim follows from syntax changes.
- **Join:** merge isolated lanes into `main`, require Host CI on Windows and
  Ubuntu, and dispatch every Guest CI lane at the settled revision through
  [the validation handoff](AGENTS.md#tool-execution-and-validation). Record any
  acceptance checks outside those workflows explicitly.

The [language profile](docs/implementation/c-language-profile.md) distinguishes C17 host from admitted CompCert-C target code. Kernel, supervisor, copy-service and storage locals use narrower scopes and initialized immutable snapshots; host records use named fields where helpful. Host builds enforce strict prototypes and mutation anchors follow declarations. Frozen firmware, the source-bound IPC oracle and retained snapshots keep their bytes. `c-modern-20261031` owns hosted handoff. Private target recompilation/re-execution is deferred because the contained compiler is unavailable; no fresh target verdict is claimed.

## Host CI scheduling

Host CI's mutation-test partitions allocate more runners to the measured Ubuntu
bottleneck within the existing hosted concurrency budget. The workflow owns the
platform counts. Every mutation and behavioral case, both unpartitioned jobs,
model hooks, workflow analysis and both aggregate verdicts remain mandatory.
Pristine baselines, isolated mutant processes, repair checks, deadlines and the
Guest CI handoff retain their existing contracts.

Acceptance requires the focused workflow, sharding and runner controls, static
analysis, and passing Host CI on the settled revision. Compare completed hosted
job and mutation-phase timings with recent runs, record revisions and input scope
under [the performance contract](tools/performance.md), and distinguish workload
redistribution from reduced total validation work. Dispatch every Guest CI lane
for the same revision and finish without waiting for its verdict. No checker,
proof, model, cache-acceptance or test-selection change belongs to this task.

## Development dependencies and independent checks

The [bounded integration record](docs/implementation/completion-log.md#development-dependencies-and-independent-checks)
covers generated host tests, release validation, profiling controls and isolated
tool trials. Keep the remaining decisions with their existing owners.

- Restore the retained controls before [hosted census sampling](#native-sail-census-validation).
  Use the resulting stacks to decide whether a parser trial is warranted.
- At [R2d](docs/assurance/rtl-cosimulation-harness.md#formal-front-end-candidate),
  repeat the front-end checks on the curated core and clocked wrapper before
  relying on any bounded result. At U-26-ii, take the
  [standard RV64 controls](docs/assurance/encoding-validation.md#standard-rv64-controls)
  through the selected installed bytes and Sail semantics.
- Require fixed-width and cumulative resource checks before adopting the
  [Rocq trial libraries](docs/assurance/proof-reuse/rocq-trials.md).
  M6.2b retains the checker and conversion obligations in the
  [candidate review](docs/assurance/proof-reuse/languages.md#checker-and-conversion-candidates).
  Keep the locked gate and estimates until consumer qualification.

## Native Sail census validation

Q35q owns native inventory qualification. Full native
census generation, Python validation and retained-evidence replay are
[GitHub-hosted Actions only](docs/implementation/contracts/sail-support-census.md#hosted-only-execution).
Target a tenfold reduction in end-to-end Python replay time without increasing
peak memory. No such speedup has been measured; an interrupted local run supplies
no completed baseline.

The original three-root control emission and readings remain unavailable on the
[current host](tools/wsl-migration.md#current-host-status). Recover the exact
original controls from retained evidence or generate and bind a replacement
baseline on GitHub-hosted Actions. Bind the complete control emission and
readings for the [hosted comparison inputs](tools/ci/census-benchmark-inputs.json)
before profiling or comparing replay performance.

- Profile parsing, schema traversal, native metadata/resolver joins, control-copy
  cost and each corruption case on the exact hash-bound support and control
  emissions. Record phase and end-to-end wall time, peak RSS and temporary disk
  use, with runner image, interpreter, source revision and repetitions.
- Use the profile to identify remaining costs in the
  [compiled schema and branch selection](tools/performance.md#october-30-guardrail-algorithms).
  Preserve schema vocabulary refusal, all compatible `oneOf`/`anyOf` branches
  and every existing constraint.
- Reduce redundant parsing, encoding and traversal within an invocation. Preserve
  independent artifact replay, isolated control mutations and complete per-case
  schema/graph validation; introduce no cross-call acceptance cache or omitted
  resolver effect. Differential fixtures must cover malformed as well as valid
  inputs before a replacement reader is qualified.
- Evaluate bounded hosted jobs for the control cases, joining exact source/input
  hashes and the complete case population. Keep each job below the workflow's
  runtime and measured memory/disk budgets; duplicating a large parsed graph across
  concurrent workers needs its own resource measurements. Job partitioning alone
  establishes no reduction in total validation work.

Acceptance compares equivalent complete work on the same hosted runner image and
input bytes. Preserve the full support census, positive control plus all twelve
independently validated corruptions, exact assumptions, recursive kernel joins and
unchanged-input checks. Record the actual speedup and resource results under [the performance rules](tools/performance.md); retain any baseline gap or missed target explicitly.
This follow-up changes neither Q35q's acceptance nor its candidate/campaign allowances.

## Proof and specification proposals

These proposals retain the [proof map](docs/assurance/unassigned-proof-map.md)'s obligation endpoints and transfer analysis. Commissioned aliases point to their
existing priced owners; other ranges remain prospective and outside the priced
implementation total. No proposal adds a dependency to M8a. Numbered inventory
rows and map-section references in these proposals and the mandatory-work list
refer to the proof map and its linked inventory, rather than this plan's component
sections.

Each proposal carries its class and range on the plan's conventions, its kind, and the four dispatch clauses. The aliases point to their commissioned work. [U-26](#u-26) is assigned to the pre-M8a production admission path.

- **U-01 · Author the security policy model** · 32 h, range 18–46 · X · `S`. **Start:** R-08-024 through R-08-028, R-17-012, R-05-156a, R-05-156b, R-08-027a, R-08-027c, ApexTheorem.v's `Vocabulary`, HandlerGraph.v's typed graph. **Owns:** one file under `proofs/` instantiating `Policy`, `indist`, `Declass`, `D` and the three `release_*` quotients over a compartment type read from the composed graph and an input type carrying content and cycle-level arrival timing, stating `explicit_flow_noninterference` and `declassified_flows_authorized` as theorem targets, the device-observation clause as a named definition, and each R-05-156b proviso proved as a lemma or refuted by a constructed instance. **Check:** `python tools/run.py proofs` reports the file's constant count with an empty assumption set; two witnesses land, one where a release bound wider than the user named is refused (R-17-012's leak) and one where the named grant flows; a refuted proviso names the register amendment it owes; both field-binding rows stay `none yet`; K-109 binds the header. **Join:** U-25 reads the isolation predicate; the row flips to `authored` only at its R-05-150 review, Tier A.
- **U-02 · Author the NoC and island isolation model** · 30 h, range 16–44 · X · `S`. **Start:** R-15-211, R-15-222, R-15-222a, R-15-223, R-15-228, R-15-228d, R-17-003b through R-17-003d, U-03's arbiter relation, U-05's schedule record, M0.14's class constants, Q22e's verdict on the store-buffer arm. **Owns:** one file under `proofs/` stating `timing_isolation` as a 2-safety hyperproperty over a timing observation of one partition's own accesses, parametric over the arbiter relation, the slot table and the latency constants, quantifying over the flush at switches, the per-island arbitration, the per-core rotation, the link's slot table and the socket's transfer slots, with the shared-macro periphery named as the physical residual it does not carry. **Check:** the assumption audit is empty; a work-conserving arbiter, a slot reassignment, a data-dependent grant and a link landing that depends on a peer's readiness are each refuted instances; Q23f's composed statement compiles against it; K-109. **Join:** seams 1 and 2 read the field; the row flips at review, Tier A.
- **U-03 · Put the TDM NoC arbitration and the per-island memory arbitration in the Sail model** · 18 h, range 12–24 · I · `S`. **Start:** R-15-211, R-15-228, R-15-222a, R-15-212, R-11-017's slot table, M0.14 and M0.16, Q22e's `phase-service` contract seam. **Owns:** the arbiter's transition relation and the slot table as composition declarations in `model/`, refused where malformed, with no requester-visible window beyond the schedule's, and the mapping of the emitted schedule into `phase-service --contract`. **Check:** `python tools/run.py model build` green; seeded refusals fire for a work-conserving grant, a slot with two tenants and a grant that reads occupancy; the differential corpus gains one member whose digest is unmoved when an unrelated island's load changes; `git ls-files --eol` reads `i/lf w/lf` on every touched file. **Join:** U-02, the NoC block after U-24, Q22e's instance.
- **U-04 · Author the island binding map's schema** · 8 h, range 5–11 · I · `S`. **Start:** R-15-228, R-15-228a, R-15-226, R-15-247p, M0.14's record, M0.17's contract, R1c-i's emitter and validator. **Owns:** composition keys naming islands and binding each bank, macro and tier to one, the devicetree node, the validator's refusals, every assignment pending. **Check:** a bank bound twice, a high-assurance island sharing a macro, and a domain granule split across islands are each refused; `dtc` compiles the tree; a checker rule holding the three readers together is proposed with its id owed. **Join:** row 8's model reads the map; R-15-108's exploration supplies values outside this slice.
  The [composer declaration](tools/composer/README.md#memory-island-declarations) binds banks, macros and tiers and emits a standalone devicetree. Focused checks refuse duplicate ownership, high-assurance macro sharing and split granules. Native `dtc` compiles the projection. The attested Sail devicetree, static memory-plan consumer and corresponding three-way checker remain open. R-15-108 supplies the physical assignments.
- **U-06 · Author the reset and power sequence table** · 10 h, range 6–14 · I · `S`. **Start:** R-15-198, R-15-247d, R-15-247q, R-15-228h, R-15-228i, DischargeSequence.v, M0.16. **Owns:** the table's schema in the composition, its dependency order, ready indications, timeouts and suffix re-entry points, its devicetree emission, and row 26's ordering as a predicate over the table. **Check:** a cycle, a step with no ready indication, an entry point that is not a suffix, and a discharge after addressability are each refused; `required_order_is_adjacency` holds of the emitted table's discharge suffix; `dtc` compiles. **Join:** RotFirmware.v's execution of the table is a later refinement; rows 12 and 26 flip together at review.
- **U-08 · Author the cost- and leakage-annotated projection of the Sail model** · 20 h, range 12–28 · I · `S`. **Start:** R-15-095, R-15-101, R-13-017, R-18-024, R-15-053, R-05-070, the profile's instruction rows, M0.14's constants. **Owns:** a per-instruction-row table keyed by operand memory class and operating point, each magnitude a symbol with `qualified` false, and per row the leakage class, data-independent by `Zkt` and `Zvkt` membership, address-leaking for memory operations, the two vector exclusions, generated from the profile and held by a K-88 host row, with the observation functions in the emitted term's vocabulary. **Check:** the table's rows and the profile's instruction rows agree in both directions; a seeded instruction moved off the list is a finding; the projection compiles under `run.py proofs`. **Join:** U-09 fills magnitudes; U-27 and U-28 state over it; U-02 reads its observation.
  The [timing-model comparison](docs/assurance/proof-reuse/systems.md#sys-hls-wcet-extracting-core-latencies) gives an independent way to challenge one instruction row's assumed starting state and stall cost where a matching model exists. U-09 still owns the cycle evidence and R-05-103 the refinement that justifies the bound.
- **U-09 · Measure the latency magnitudes on the curated RTL** · 12 h, range 6–18 · X · `M`. **Start:** U-08's table, R1b's curated datapath, R2's co-simulation, the corpus. **Owns:** per instruction row and memory class, the cycle count under Verilator, entered as `rtl-evidence` with its predicate and revision, re-taken on the FPGA at M9. **Check:** use [matching observation windows](docs/hardware/fpga-bring-up.md#separate-execution-from-transport) after checking the intended effects. Each figure names its predicate and revision. An unmeasured row stays symbolic. **Join:** row 15 flips to `partial` at review. Silicon magnitudes require R5 and M9a.
- **U-11 · Author the HAL hardware contracts** · 16 h, range 10–22 · I · `S`. **Start:** R-05-082, R-05-082a, R-05-138, R-15-206, R-15-208, R-15-208a, U-10, M5.3's modeled block device, RingContract.v. **Owns:** one contract per device class over its Sail device model: the initialized postcondition, the linear in-flight token, completion returning ownership, the root capability's origin, with witnesses. **Check:** a primitive exposing CPU payload access while the device owns the range is refuted; a descriptor retaining authority after completion is refuted; `run.py proofs` reports the count; K-109. **Join:** M6.5b's proofs open on it; the HAL implementation is outside.
  Use HoldFast's [device ownership cases](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/language/systems-profile.md#device-ownership-across-a-foreign-boundary) for the witnesses. Keep backing unavailable until ordered completion or a proved abort and drain. A timeout alone returns no ownership. Pass the same histories to M6.5b-ii.
- **U-14 · Prove one descriptor end to end** · 24 h, range 14–34 · X · `S` and `P`. **Start:** U-12, compatible Narcissus source with checked assumptions after [U-13's refusal](docs/implementation/completion-log.md#u-13--qualify-narcissus-at-the-locked-prover), the immutable-module manifest or the pack manifest as the descriptor, R-05-051a. **Owns:** the Narcissus format, its correctness pair, its canonicity theorem over the whole admissible language, and the measured cost of one descriptor. **Check:** `run.py proofs` reports the count with an empty assumption set; a second admissible encoding of one value is refuted; the lowering is Q2b's route and claimed only if that route is accepted. **Join:** every further descriptor priced at entry against this measurement.
- **U-15 · Decide the Wasm curation route** · priced at Q34g · `D`. **Start:** R-14-013a through R-14-013d, the parsers record's three pins. **Owns:** gitlinks for WasmCert-Coq, Iris-Wasm and the specification; the licences read at the pins with the reciprocal directories enumerated; a build against the locked prover or a record of its failure; `Print Assumptions` over `t_preservation` and `t_progress_interp_ctx`; the `Parameter` set; the complete-language coverage frontier per instruction and type; the curation route between WasmCert-Coq and SpecTec's emitted definitions. **Check:** the receipt names each figure with its predicate; a reciprocal directory the artifact would need is a finding and not a vendoring. **Join:** U-16.
- **U-16 · Author the pinned Wasm guest semantics** · priced at Q34g · `S`. **Start:** U-15, R-14-013b, R-14-013d. **Owns:** the artifact in this repository: the complete Core 3.0 inventory against frozen upstream definitions, the host relation specialized to manifest-named imports and curated concrete SIMD/GC/reference/exception semantics. Missing upstream cases block completion rather than define a smaller released language. **Check:** every Core 3.0 instruction and type resolves to an upstream definition at the pin; no standard feature remains excluded; the artifact compiles under the gate with its assumption set enumerated and any upstream `Parameter` booked as an R-05-164 question; K-109. **Join:** the interpreter and both theorems outside.
- **U-18 · Author the Bluetooth pairing reference model** · 24 h, range 14–34 · X · `S`. **Start:** the [selected OSU pairing source and terms](docs/assurance/proof-reuse/protocols.md#radio-source-selection), R-12-043b, R-12-043c, R-12-043e and SupervisionTree.v's shape. **Owns:** the tracked source pin, the pairing subset's Rocq state machine, the rule-to-transition correspondence table, the four properties restated as theorem targets, and the remaining L2CAP/GATT procedures and timers listed under R-05-050's posture. This subset does not retire row 22's complete reference-model obligation. **Check:** every Tamarin rule maps to a transition or is listed excluded; a seeded dropped transition fails the table's totality; `run.py proofs` reports the count; K-109. **Join:** rows 19 through 21 priced at entry; the sequencer refinement outside.
- **U-19 · State the signature-and-token detection theorem** · 20 h, range 12–28 · I · `S` and `P`. **Start:** Q3c's accepted relation, R-16-008c, R-16-008f, R-17-058b. **Owns:** the construction as a model, the region's control-flow graph, the signature fold, the doubled comparison and the token, with the detection theorem as a target over Q3c's relation and a proof over the model instance. **Check:** every in-model fault of the model instance withholds the token; a single comparison and a fall-through each yield a refuted instance; the assumption set is empty. **Join:** the post-M10 reduction cites the target; the binary-level check is `artifact-admission`'s.
- **U-20 · Qualify a protocol and probabilistic proof foundation** · 14 h, range 8–20 · X · `D`. **Start:** R-05-163, R-05-164, the protocol and crypto records' pins. **Owns:** Cryptis, SSProve and FCF built at the locked prover or their recorded failures, `Print Assumptions` over `nsl_secure` and `security_based_on_prf`, the comparison with the empty declared set, and either a foundation with its axiom list as a proposed amendment or a refusal. **Check:** each closure is listed by name; no declaration is added inside any development. **Join:** M6.9c, Q23c, Q24c, M5.5, the post-M10 probing model. The local ProbingModel probability record and positive finite mask-counting instance supply only that finite consumer's mass and normalization laws. They are not an SSProve/FCF qualification. Any retained adapter must expose named nonnegativity, normalization, pushforward/reindexing and assumption closure at the lock; fixed-list probe security and adaptive strategy security require distinct verdicts.
- **U-21 · Emit and identify the canonical machine term** · priced at Q35b · `D`. Q35b in [the implementation plan](PLAN.md#q-assessment-actions) owns its Start, Owns, Check and Join.
- **U-23 · Probe Kami and Kôika at the locked prover** · 10 h, range 6–14 · X · `D`. **Start:** R-15-091, R-15-092, the hardware record's two pins, the third-party reading. **Owns:** gitlinks, builds at the locked prover or their failures, `Print Assumptions` over `fetchDecode_refines_fetchNDecode` and `compiler_correct`, and Kôika's version election as an upstream defect. **Check:** the receipt; nothing vendored. **Join:** Q22d, Q23g, U-24.
- **U-24 · Refine the memory sequencer as the first route (a) block** · 40 h, range 22–58 · X · `P`. **Start:** U-21, U-23, Q22d's boundary, M0.16's model, R-15-247e, R-15-247f, R-15-247q. **Owns:** the sequencer in the elected DSL, the refinement theorem to its Sail device model over the canonical term, and the emission correspondence under Q22d's tier. **Check:** the theorem checks in the prover; a seeded cadence defect is refused; the emitted RTL elaborates under `rtl elaborate` with the provenance record's row re-bound; no claim above Q22d's tier. **Join:** the fabric, the NoC block and the remaining sequencers priced at entry.
- **U-25 · State the robust-preservation criterion** · 24 h, range 14–34 · X · `S`. **Start:** U-01, R-05-024, R-05-025, R-05-026, R-05-032, the SECOMP pin, F-520, AdmissionPath.v. **Owns:** the criterion as a definition giving `binary_refines_source_robustly` its meaning over source programs with the composed graph, contexts as admitted binaries, isolation as row 2's predicate under T's observation, and a clause-by-clause comparison with `RSC.v` mapping each of its axioms to a local premise or a refusal. **Check:** the assumption set is empty; a context breaking isolation under a non-robust translation is a refuted instance; the comparison maps each `RSC.v` axiom [SECOMP#21](https://github.com/secure-compilation/SECOMP/issues/21) shows inconsistent to a refusal and takes nothing resting on the back-translation's false `step_fix_fix` as a start-from (F-520). The source/target observation relation, adversarial-context quantifier, permitted declassification and termination/progress treatment are explicit; omitted timing observations and incompatible context or release relations are refuted examples under R-05-161 and the [trace-relating source inventory](docs/assurance/proof-reuse/languages.md#trace-relating-secure-compilation-and-composition); K-109. **Join:** the backend's proof at entry after M1.2f and U-22.
- **U-26 · Decide the validation instrument and state one record** · priced at [U-26](#u-26) · `D`. The toolchain checklist owns the decision and checked instance. The [production scopes](#production-admission-foundations) own the subsequent producer and installed-artifact records.
- **U-27 · State constant-time type soundness over the leakage projection** · 16 h, range 9–23 · X · `S`. **Start:** U-08, R-05-062, R-05-069, R-05-070, R-05-071, R-13-020, the TAL's attribute. **Owns:** the metatheorem's statement, that well-typed under the secret-taint attribute implies the leakage trace is a function of public inputs, as a target joined to `cheri_tal_soundness`, with witnesses. **Check:** the assumption set is empty; a secret reaching a branch, an address, a variable-latency operation and the vector datapath are each refuted instances, R-05-070's four; K-109. **Join:** the metatheorem's proof with `CJ-TAL-SOUND`'s owner.
  Use the [HoldFast tag comparison](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/tools/rocq/secret_tag_verify.v) for the branch witness. Keep the submitted tag and length public and fixed. Vary the first mismatch in the secret expected tag. The [constant-time comparison](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/language/systems-profile.md#secret-processing-client) must preserve branch and address traces through verdict release. The early-exit version returns the same Boolean but must fail that trace check. Instantiate the witness against U-08's observations. The TAL theorem and final-image leakage checks stay open.
- **U-28 · State WCET soundness over the cost projection** · 14 h, range 8–20 · X · `S`. **Start:** U-08, U-05, R-05-102, R-18-024, R-17-041, R-11-006. **Owns:** the theorem shape: the max-path sum over a typed control-flow graph with loop bounds bounds every execution's cycles under the annotated term, with `timing_isolation` as the named premise and no interference term. **Check:** the assumption set is empty; an unbounded loop yields no bound rather than a loose one; a seeded latency below the table's is a refuted instance. **Join:** the toolchain pass and the proof at entry.

## Mandatory work outside the priced total

The [production laptop program](#production-security-qualification) introduces mandatory work beyond its bounded integration cells. Q50a owns the complete release decision and all independently reviewed joins. Q50b/Q50c own full-history policy proofs, universal Wasm object-safety evidence and checker soundness, and per-principal capacity across the entire roster. Q50d owns construction and qualification of all covered physical paths and mixed-fault campaigns. Q50e owns complete custody transitions, durable recovery and crypto lifetime evidence. Q50f and Q29 own proofs for each enabled transport and the later browser. Q50g/Q50h own production consent studies, offline recovery drills and support exercises. Q50i owns source-to-installed flow proof reuse and the visible-pixels export join. Q50j owns both endpoints and external private provisioning for the statistical transfer. Q50k owns release-wide digital layout correspondence. Include universal guest safety, per-principal resource capacity, immutable inherited data policies, survivable saves, two-fault proofs and refresh-path placement in the full construction budget. The first integration estimates do not price these full deliverables. Scope and price the remaining implementation, proof and production work at each owner once its design, specimen or service inputs exist and before dispatch. The production decision requires all applicable results on the same configuration.

The register requires the work below. Add an estimate at its owner when the scope and acceptance predicate are settled. Field population and physical measurements already assigned to R5, M9, M9a and M3.6b belong to those items. Q34g prices the Wasm interpreter, its parser, lowering and proofs, and Q34f prices the host integration.

- **The Iris-over-Sail logic's establishment**, R-13-017's four theories with the Katamaran and μSail agreement theorem: the hardening owner Q2c's `machine-logic` key names. U-22's reviewed breakdown has landed; Q35m/Q35k/Q35l price the bounded dependency trial and conditional unary/byte increments. Required selected-subset agreement must be scoped, priced and landed before Q35k; full agreement and the remaining theories stay unpriced and require their own implementation scope and estimate before construction.
- **The remaining route (a) refinements**: the DMA fabric and the TDM NoC block after U-24, the remaining fixed-function sequencers, Q23g's endpoint theorem beyond its predicate, the hyperproperty half of every block, and the FEV evidence R2 and R3 owe the imported cores. R1c selects route (a) for the RoT core and records the register amendment it still needs. The crypto core's masked datapath still needs a route decision. Assign the refinements and countermeasure work after their routes are recorded in the register.
- **The robust-preservation proof** over the backend, per pass, and its preservation through M1.3 and M1.3a's optimizations: M1.2's children own the backend and exclude the proof; priced at entry after M1.2f and U-22.
- **The R-05-023a producer, the per-image records and R-05-026's correspondence theorems** follow [U-26](#u-26) in the [production admission foundations](#production-admission-foundations). R-07-050's fast-path proof uses the same logic and retains separate implementation scope.
- **The constant-time metatheorem's proof and every per-binary proof**, and with them **CHERI-TAL soundness** (`CJ-TAL-SOUND`, R-18-018's second sub-deliverable), which carries no cell, and the Binsec/Rel bring-up gate.
- **The WCET toolchain pass** (R-18-024's second sub-deliverable), which carries no cell, the on-device integration on M6.2b-ii's route, and the soundness proof.
- **Row 2's flow theorem** over the kernel and the robust-declassification proof: the kernel's refinement (R-07-001, R-08-022), for which M4.4 prices bring-up alone.
- **R-15-108's design-space exploration**, which fixes row 9's values, row 15's pipeline depths and the TDM schedule, and sits outside the grand total by the plan's own statement.
- **Row 10's remaining descriptors**, the ASN.1 to Narcissus front end (R-18-029), the NAS grammar with its differential corpus (R-05-050), each descriptor's copy-once Clight lowering (R-05-043, Q2b's route for one), and each canonicity theorem: priced per descriptor at entry after U-14.
- **Rows 19 through 21's models and row 22's remaining L2CAP/GATT procedures and timers**, priced at entry after U-18's pairing subset, and **all four sequencer refinements** with their Lustre nodes on M6.1b's route.
- **The R-16-008f theorem on the final binary**, the compiler-emitted signature instrumentation, which no toolchain cell owns, the countermeasure construction, and the R-17-058d reduction the post-M10 cell prices over accepted premises.
- **The TLS implementation** for M6.9a and **the HAL implementation** for row 18, each in certifying Rust (R-05-084), and with them **R-18-014's certifying Rust compiler**, whose remaining functional adaptation and certificate obligations carry no cell. Under [the shared-lowering adoption](docs/background/architectural-alternatives.md#sharing-verified-lowering-before-a-second-native-compiler-adopted-for-backend-frontend-retained) (R-18-014, R-18-015), the certifying safe-Rust MIR front end shares the CHERI-CompCert native purecap backend while preserving safe-Rust source, temporal safety, typed control flow and automatic CHERI-TAL certificate emission, and Gallina-authored base components reach that same backend through checked GC-free C synthesis or refinement. Every frontend, certificate and consumer obligation remains required; no numerical saving or proof status is inferred ahead of Q2b's target comparison.
- **The certifying-Rust certificate mode and the full Iris refinement proofs** for the kernel and the storage stack, the hardening program the post-M10 opening names.

## Security-policy realization and review

U-01's [authored model and proposed acceptance predicate](docs/assurance/security-policy-model.md#10-acceptance-predicate-and-remaining-work)
remain subject to independent review. The following open work connects that model
to the implementation and its proofs. These existing obligations retain their
owners and acceptance boundaries; this list creates no additional priced cells
or completion credit.

| Remaining work | Owner and required result |
| --- | --- |
| Graph and object realization | Composition/kernel work: derive labels and channels from the admitted graph, bind object identities and rights to CHERI bounds, and bind the total site space to repeated external events |
| Complete observations | R-08-027a through R-08-027c: bind the snapshot observation fields to full histories and the actual scheduler, termination and restart transitions; establish schedule-only observable progress |
| Consent and lifecycle realization | Powerbox, trusted path and storage work: authenticated live/recorded witness production, freshness, request gating, one-shot consumption, revocation, cuts, record compatibility and unique act-instance indexing |
| Full robust-strategy theorem | R-08-025 and R-08-022: prove the strategy/input correspondence, including permitted revoke-only actions, over the kernel and multikernel semantics |
| Runtime arrival release | Q50b implements content-only authorization, a separately authorized bounded timing projection, full-history progress/fault checks and the composed coalition budget under R-05-156c and R-05-156d |
| Unconditional apex use | Apex integration: discharge or replace extensionality premises and bind actual D to the compared executions, without `True` placeholders for other workstreams |
| Compiler preservation | `CJ-SECOMP`: state and prove robust preservation against the reviewed isolation model |
| Independent review | R-05-150 and R-08-028: review both artifacts at the same edition and set crown-jewel row 2's status |

## Language core proposals

The [whole-system proposal](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#holdfast-whole-system-authoring-proposal)
has separate decisions for software, proofs and hardware.
[Software migration](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/PLAN.md#q25dc) can start on
the accepted retained compiler route once the release and component
contracts qualify. Carry the same implementation and caller proofs forward
where possible. Moving to direct native emission requires fresh representation,
linkage and final-image evidence. M1.10 qualifies the resident toolchain
independently of a system-wide migration.

Retain Rocq/CIC checking and [authored Sail](docs/spec.md#r-05-019c).
Changing either requires the applicable [semantic review](docs/spec.md#r-05-020)
and register amendments. A machine replacement must demonstrate agreement
and [recheck every affected consumer](https://github.com/symbiogenesis/HoldFast/blob/fd5e1735f4cf0bdedf55702de460873c8f197775/docs/extensions/unified-source-contract.md#replacement-admission)
in one generation, including binary proofs and hardware refinement.

## Machine-logic compatibility continuation

The [dependency trial](docs/assurance/machine-logic-dependency-trial.md) records the accepted bounded trial and its failures.

The [opam compatibility policy](tools/opam/README.md) permits an immutable
source route with bounded reviewed patches at the locked versions, so a release
publication is no longer a prerequisite for this continuation. The
[Sail support package trial](tools/opam/sail-compatibility.md) demonstrates
that route's build boundary. Keep Rocq 9.3.0 and the other dependency versions
fixed for the [RecordUpdate comparison](docs/assurance/machine-logic-dependency-trial.md#separately-scoped-unpriced-continuation).
This continuation preserves strict diagnostics and the exact assumption policy.

The [RecordUpdate packaging check](docs/assurance/machine-logic-dependency-trial.md#recordupdate-through-opam)
passed at the immutable opam pin in the private qualification switch. The strict
notation regression imports the installed package and reproduces the upstream
print reference. Use that package for the frozen client comparison below.

The machine-logic foundation owner and opam carriage owner must review and price
one source-compatibility continuation before dispatch. Its identified work is:

- Qualify the merged RecordUpdate notation repair against the frozen Islaris
  and Lithium clients. Resolve those clients' namespace deprecations,
  Katamaran's separate postfix notation, and the source-level pinned-setting
  conflicts with the compiler settings fixed.
- Select the [merged upstream import cleanup](docs/assurance/machine-logic-dependency-trial.md#the-programequality-imports-separate-assumption-conflict), verify the absence of its
  loaded `eq_rect_eq` axiom in the complete candidate closure, and select the
  remaining Equations, stdpp-unstable/bitvector and isla-lang generation inputs
  with their actual licences and exact identities. No API port depth is measured
  by the dependency trial's early failures, so deeper API work is neither asserted necessary
  nor included in a numerical estimate.
- Establish the frozen elaborated readings required by the
  [proof-assistance workflow](docs/assurance/proof-assistance.md#statement-freeze), compile both
  complete selected closures under unchanged strict settings, enumerate their
  exact assumptions and read their recursive kernel summaries. Any changed
  frozen meaning returns to its owner instead of being accepted as a repair.
- Decide carriage separately and take fresh hosted acceptance over the settled
  inputs. Only an accepted compatible/carried result opens Q35k.

This is unpriced source-compatibility work, not an extension of Q35m's bounded
trial estimate. It authorizes no shared-switch change, framework replacement,
semantic weakening, μSail translation or new assurance assumption.

## Hardware proof reuse follow-through

The [hardware proof inventory](docs/assurance/proof-reuse/hardware.md#negative-findings-and-concrete-next-uses)
owns the source qualifications and gaps behind this reuse order. HW identifiers
refer to its entries. These comparisons retain their existing implementation
owners and do not commission an additional workstream.

1. Extend the local capability-property comparison with HW-02's questions.
2. Use HW-10's state-invariant and observation decomposition when implementing
   RTL refinement.
3. Use HW-17 instead of a fresh dependency analyzer where broader context work
   needs one.
4. Qualify HW-18 before re-authoring generic leakage composition.
5. Use the already pinned OpenTitan assertion generator at the concrete ECC
   milestone.
6. Evaluate Kami/Silver Oak for a named newly authored hardware block with an
   explicit Sail bridge.

Each next use must record the actual imported files, dependency notices, theorem
assumptions and replay command. The inventory itself changes no requirement,
completion claim, upstream pin or proof assumption.

## Assessment follow-through

The [critique](docs/background/critique.md) owns the findings and dispositions.
The permanent critique ID below is a follow-up within Q22e, with no additional
estimate or independent completion claim.

10. **Resolve the store buffer against phase service.** Q22e owns the comparison; [the alternatives entry](docs/background/architectural-alternatives.md#delete-the-store-buffer-sequential-consistency-by-absence-distinguished-from-buffer-retained-sc) owns its disposition and symbol table.

    Zero-wait deletion for arbitrary admitted code is ruled out on every second-class bank (refresh grants no requester service) and every multi-domain island. A single-domain first-class island qualifies only if bank occupancy is one cycle (R-17-041's crown-jewel residual), or checked code/schedule evidence forbids same-bank requests within that occupancy; the restricted companions still lack that certificate.

    The synthetic assessment covers average-rate grant gaps, joint acceptance, refresh, frame wrap, one hart's acceptance order across unequal fabric paths, and an occupied bank on arrival. `phase-evaluate` joins schedule extraction, conservative cost arithmetic and completion analysis separating in-flight-to-bank-acceptance time from total issued-operation drain. Receipts derive their open verdict from composition qualification/freeze flags and the schedule, whose producer artifact is absent.

    The open cost branch compares bounded issue stalls with switch savings. Required coefficients remain R-11-017's emitted schedule, R-15-108's widths, R-15-228's binding map and R-15-052b roster, R-15-247m's qualification, R-07-032/R-11-006's switch count, and R-17-041's unfrozen switch constants. The second-class comparison uses R-15-015b's ordered unbuffered baseline and R-15-218's SRAM-only drain. It still needs qualified routing, grants, occupancy and permitted refresh phases under R-15-247m, plus R-07-040's complete timer residency under the actual schedule; no finite bound means refusal.

    The synthetic `phase-stall` instrument bounds issue waiting over declared per-hart programs and joins cost arithmetic. Its mode-transition extension checks modes/transitions as one reachable product. Both retain every coefficient as owed. Keep the Ztso baseline until the cost branch is decided.

---

## Upstream contributions and adoption

The candidate mapping, captured GitHub facts and review evidence live in
[the upstream snapshot](docs/implementation/upstream-prs/snapshot.json) and
[review tracker](docs/implementation/upstream-prs.md). The generated table below
is their sole next-action view; regeneration preserves the candidate IDs.
Upstream submissions and adoption retain their own authorization, licensing
and local acceptance boundaries.

The [Sail support](docs/implementation/upstream-prs.md#upstream-17) and
[emitter](docs/implementation/upstream-prs.md#upstream-18) changes are the
first pair to prepare because both have private comparisons. The
[tag interface](docs/implementation/upstream-prs.md#upstream-16) can proceed
in parallel. Their immediate benefit is less private patch maintenance.
For new proof work, [WasmCert block updates](docs/implementation/upstream-prs.md#upstream-54)
have a concrete interface to implement. The [MetaRocq guard](docs/implementation/upstream-prs.md#upstream-55)
depends on finding the prototype and matching its laws to our checker.
Reprice a local item only when qualified reuse removes named work from it.

Keep [WAH](docs/implementation/contracts/wasm-execution.md#host-import-replay)
as a host comparison. The [proof reuse assessment](docs/assurance/proof-reuse-bearing.md#proof-production-and-replay)
covers Almide, Iris-RichWasm, Keel, Sumatra, Theorem Labs and CertiRocq.
Their examples inform local proofs. No specific change to those upstreams
has been shown to remove the remaining obligations.

<!-- upstream-backlog:start -->
<!-- Generated by docs/implementation/upstream-prs/render.py from snapshot.json. -->

GitHub status observed **2026-12-15 02:44:52 UTC**, for `symbiogenesis`.

Candidate IDs link to the [review evidence](docs/implementation/upstream-prs.md). **TBD** means no matching authored PR is recorded. Watches and proposals retain their classifications; an upstream merge supplies no local qualification.

| ID | Upstream / work item | Priority | PR | Status | Next action |
| --- | --- | --- | --- | --- | --- |
| [1](docs/implementation/upstream-prs.md#upstream-1) | `rems-project/coq-sail` — Remove unnecessary Eq_rect_eq dependence | n/a | [#14](https://github.com/rems-project/coq-sail/pull/14) | Open | Track upstream review and validation. Qualify the existing Q35g repair through the paired support carriage route. |
| [2](docs/implementation/upstream-prs.md#upstream-2) | `rems-project/sail` — Refresh LSP state after dependency edits | n/a | [#1786](https://github.com/rems-project/sail/pull/1786) | Open | Follow maintainer review. Run the pinned FreeHold LSP integration with unsaved-dependent, file-removal, project-isolation and symlink-retarget controls before retiring the overlapping local patch. |
| [3](docs/implementation/upstream-prs.md#upstream-3) | `tchajed/coq-record-update` — Support Rocq 9.3 postfix update syntax | n/a | [#68](https://github.com/tchajed/coq-record-update/pull/68) | Merged | Use the [private opam pin](docs/assurance/machine-logic-dependency-trial.md#recordupdate-through-opam) for the frozen Islaris and Lithium client comparison. Require strict compilation, unchanged elaborated readings and exact kernel assumption closure before qualified carriage. |
| [4](docs/implementation/upstream-prs.md#upstream-4) | `rocq-prover/rocq` — Opt-in axiom-free checker exit status | n/a | [#22609](https://github.com/rocq-prover/rocq/pull/22609) | Merged | At qualified prover adoption, qualify -axiom-free without -o across recursive, -norec, -admit, sealed, primitive and rewrite-permission cases with candidates 10, 21, 22 and 47 before replacing context-summary parsing. |
| [5](docs/implementation/upstream-prs.md#upstream-5) | `rems-project/sail` — Expose opt-in constructor splitting for C/C++ | n/a | [#1788](https://github.com/rems-project/sail/pull/1788) | Open (merge conflict) | Reconcile the patch with parameterized constructor splitting on `sail2`. Replay generated calls, refusal fixtures and the C/C++ matrix on the revised head before qualifying the generated model. |
| [6](docs/implementation/upstream-prs.md#upstream-6) | `rems-project/sail` — Bulk physical-memory transfer and raw loading | n/a | [#1789](https://github.com/rems-project/sail/pull/1789) | Open | The [combined qualification](tools/ci/README.md#combined-dependency-qualification) passed. Keep scalar reads until upstream accepts the change and the adopted runtime passes model revalidation. |
| [7](docs/implementation/upstream-prs.md#upstream-7) | `riscv/sail-riscv` — Regenerate outputs when the Sail toolchain changes | n/a | n/a | **TBD** | TBD: package the local content-fingerprint and regeneration controls for upstream review after hosted qualification. |
| [8](docs/implementation/upstream-prs.md#upstream-8) | `katamaran-project/katamaran` — Remove unused Program.Equality imports | n/a | [#73](https://github.com/katamaran-project/katamaran/pull/73) | Merged | Use the selected reference containing the merged import cleanup for the separately commissioned machine-logic compatibility continuation; qualify the complete closure at locked Rocq 9.3 before carriage. |
| [9](docs/implementation/upstream-prs.md#upstream-9) | `rems-project/coq-sail` — Make classical real-number dependencies optional | n/a | [Reference](https://github.com/rems-project/coq-sail/blob/e7b914cddc032e3676eebd87a808229828013e9c/src/Values.v#L73) | **TBD** | TBD: agree library API and conditional Sail-import design. |
| [10](docs/implementation/upstream-prs.md#upstream-10) | `rocq-prover/rocq` — Account for sealed implementations under -norec/admission | n/a | [#22611](https://github.com/rocq-prover/rocq/pull/22611) | Merged | At qualified prover adoption, compare native admitted-root contexts with the current cover pass and retire only that redundancy; keep checked sealed-field audits and qualify the combined -axiom-free options with candidate 4. |
| [11](docs/implementation/upstream-prs.md#upstream-11) | `lowRISC/cva6-cheri` — Independently configure Zbkb and Zbkx | n/a | [Reference](https://github.com/lowRISC/mocha/issues/748) | **TBD** | TBD: discuss configuration controls and decoder-matrix tests with upstream. |
| [12](docs/implementation/upstream-prs.md#upstream-12) | `CHERIoT-Platform/cheri-rust` — Preserve capability tags in small-aggregate calls | n/a | [Reference](https://github.com/CHERIoT-Platform/cheri-rust/issues/271) | **TBD** | TBD: coordinate ABI rules and add Rust/Rust plus Rust/C regressions. |
| [13](docs/implementation/upstream-prs.md#upstream-13) | `CHERIoT-Platform/cheri-rust` — Test capability-metadata misuse during CTFE | n/a | [Reference](https://github.com/CHERIoT-Platform/cheri-rust/issues/204) | **TBD** | TBD: add positive and rejection tests requested by upstream. |
| [14](docs/implementation/upstream-prs.md#upstream-14) | `CertiRocq/certirocq` — Fix OCaml 5.2+ bootstrap Hd_val collision | n/a | [#167](https://github.com/CertiRocq/certirocq/pull/167) | Merged | Initial backport build passed; production adoption deferred at user request pending consumer checks, clean replay and complete-vector acceptance. See the [backport record](tools/opam/certirocq-hdval-adoption.md#deferred-qualification). |
| [15](docs/implementation/upstream-prs.md#upstream-15) | `lowRISC/mocha` — Add richer optional retirement tracing | n/a | [Reference](https://github.com/lowRISC/mocha/issues/231) | **TBD** | TBD: agree generic optional tracing based on existing RVFI values. |
| [CI-1](docs/implementation/upstream-prs.md#upstream-ci-1) | `CertiRocq/certirocq` — Restore the Docker CI build environment | n/a | [#168](https://github.com/CertiRocq/certirocq/pull/168) | Merged | Retain candidate 14's deferred local qualification requirements; upstream OPAM CI now runs on workflow_dispatch rather than automatically on PRs. |
| [16](docs/implementation/upstream-prs.md#upstream-16) | `rems-project/coq-sail` — Represent standalone granule-keyed capability-tag operations | Highest | [Reference](https://github.com/rems-project/coq-sail/blob/e7b914cddc032e3676eebd87a808229828013e9c/src-stdpp/ConcurrencyInterface.v#L147) | **TBD** | Compare [V1 tag semantics](docs/implementation/contracts/canonical-tag-outcomes.md#representation-and-interpretation) with the current V2 emitter and runtime. Agree the missing standalone operations with both upstreams in parallel with 17 and 18. Keep Q35p-ii on V1. |
| [17](docs/implementation/upstream-prs.md#upstream-17) | `rems-project/coq-sail` — Support strict Rocq 9.3 source syntax and scoped notation | Highest | [Reference](https://github.com/rems-project/coq-sail/tree/e7b914cddc032e3676eebd87a808229828013e9c) | **TBD** | Prepare the retained support changes with candidate 18 first. Test the shared notation on strict Rocq 9.3 clients and compare elaborated readings and exact assumptions. Keep candidates 1, 9 and 16 separate. |
| [18](docs/implementation/upstream-prs.md#upstream-18) | `rems-project/sail` — Emit strict Rocq 9.3 syntax with compatible notation scope | Highest | [Reference](https://github.com/rems-project/sail/blob/8857cacf492c71b537e879a862ab5b62ba4abf81/src/sail_coq_backend/pretty_print_coq.ml) | **TBD** | Pair the emitter with 17 and replay the frozen canonical comparison, including the upstream monadic-value and unification regressions. Q35o-ii and Q35q/Q35n-ii feed Q35p-ii before Q35b-ii can qualify the full term. |
| [19](docs/implementation/upstream-prs.md#upstream-19) | `rocq-prover/rocq` — Warn when module printing falls back to names only | n/a | [#22614](https://github.com/rocq-prover/rocq/pull/22614) | Merged | After qualified prover adoption, promote module-printing-fallback to an error in rich-print census queries. Qualify the local rocq-census producer separately under Q35q, including complete metadata coverage, implementation connections, exact assumption audits and hosted kernel evidence. |
| [R-1](docs/implementation/upstream-prs.md#upstream-r-1) | `rocq-prover/rocq` — Track regression-backed Rocq soundness backports | Highest | [Reference](https://github.com/rocq-prover/rocq/blob/74165991678536f8f31f3c7740477ce20cfdafd4/CONTRIBUTING.md#release-management) | Backport follow-up | Check with release maintainers about 22456 and verify its regression separately from the 9.3.1 bundle. Keep the guards for unresolved defects. |
| [R-2](docs/implementation/upstream-prs.md#upstream-r-2) | `rocq-prover/rocq` — Backport fixes to Rocq 9.3.1 | Highest | [#23012](https://github.com/rocq-prover/rocq/pull/23012) | Merged (watch) | The adopted lock passed [cold Guest CI](https://github.com/symbiogenesis/FreeHold/actions/runs/52252835352). Complete the Q45-ii boot-chain campaign. Keep checker fix 22456 tracked separately under [R-1](docs/implementation/upstream-prs.md#upstream-r-1). |
| [20](docs/implementation/upstream-prs.md#upstream-20) | `rocq-prover/rocq` — Keep universe-checking flags consistent across module boundaries | Highest | [#22624](https://github.com/rocq-prover/rocq/pull/22624) | Merged (watch) | Retain the exact audits. [Cold production Guest CI](https://github.com/symbiogenesis/FreeHold/actions/runs/52252835352) passed the compiler and both kernel checks for `bug_22287` on Rocq 9.3.1. |
| [21](docs/implementation/upstream-prs.md#upstream-21) | `rocq-prover/rocq` — Report unchecked sort eliminations in assumption and checker output | High | [#22294](https://github.com/rocq-prover/rocq/pull/22294) | Merged (watch) | The CIC dependency census rejects the new diagnostic. At qualified prover adoption, replay the compiler and checker refusals and clean output, including the conditionally absent empty checker section. |
| [22](docs/implementation/upstream-prs.md#upstream-22) | `rocq-prover/rocq` — Expose assumptions reached through sealed inductive declarations | High | [#22623](https://github.com/rocq-prover/rocq/pull/22623) | Merged (watch) | Qualify the merged collection change with candidates 4 and 10; update changed axiom names and context parsing, and replay recursive/admitted/sealed and unused-functor regressions before prover adoption. |
| [23](docs/implementation/upstream-prs.md#upstream-23) | `secure-compilation/SECOMP` — Remove the unused inconsistent ec_public_first_order axiom | High | [#27](https://github.com/secure-compilation/SECOMP/pull/27) | Open (watch) | Track upstream review and take the reviewed removal through Q39's contained-source qualification and whole-environment audit. |
| [24](docs/implementation/upstream-prs.md#upstream-24) | `secure-compilation/SECOMP` — Print stack-passed parameter loads and restore compiler regression coverage | High | [#31](https://github.com/secure-compilation/SECOMP/pull/31) | Open (watch) | Track upstream review; Q39 must select the applicable printer repair and replay a call reading a parameter beyond the eighth through its rebuilt contained compiler. |
| [25](docs/implementation/upstream-prs.md#upstream-25) | `YosysHQ/riscv-formal` — Correct signed division and remainder model generation | High | [#61](https://github.com/YosysHQ/riscv-formal/pull/61) | Open (watch) | Compare [both generator proposals](docs/implementation/upstream-prs.md#upstream-65) against RV32/RV64 signed, zero-divisor, overflow and word-width controls before choosing a reference. Coordinate the result with the maintainers. |
| [26](docs/implementation/upstream-prs.md#upstream-26) | `YosysHQ/riscv-formal` — Correct xperm4 and xperm8 lookup scaling in the generator | High | [#51](https://github.com/YosysHQ/riscv-formal/pull/51) | Open (changes requested) (watch) | Help complete the generator correction, regenerate outputs and add RV32/RV64 in-range and out-of-range permutation regressions before selecting a reference-model pin. |
| [27](docs/implementation/upstream-prs.md#upstream-27) | `rems-project/sail` — Prefer structural unification for type-level addition and subtraction | Medium | [#1795](https://github.com/rems-project/sail/pull/1795) | Merged (watch) | Run the numeric unification and unnecessary-cast regression at qualified Sail adoption, and compare canonical declarations and assumptions before promoting the compiler. |
| [28](docs/implementation/upstream-prs.md#upstream-28) | `rems-project/sail` — Preserve caller constraints during strict-bitvector SMT specialization | High | [Reference](https://github.com/rems-project/sail/issues/1770) | **TBD** | TBD: coordinate an upstream specialization fix and regression preserving caller constraints; retain strict-bitvector checking. |
| [29](docs/implementation/upstream-prs.md#upstream-29) | `rems-project/sail` — Keep termination-measure dependencies when slicing SMT properties | High | [Reference](https://github.com/rems-project/sail/issues/1771) | **TBD** | TBD: retain measure-only callees in the dependency closure and add reduced plus model-execution regressions. |
| [31](docs/implementation/upstream-prs.md#upstream-31) | `YosysHQ/riscv-formal` — Check only the low 32 bits of rs2 for zero in REMUW | High | [#68](https://github.com/YosysHQ/riscv-formal/pull/68) | Open | Track upstream review and workflow approval. Compare the regenerated REMUW result with [R2's word controls](docs/assurance/rtl-cosimulation-harness.md#rv64m-register-result-candidates) before qualifying a merged reference. |
| [32](docs/implementation/upstream-prs.md#upstream-32) | `rocq-prover/rocq` — Return per-root results for batched Print Assumptions queries | Medium | [#22628](https://github.com/rocq-prover/rocq/pull/22628) | Open | Follow maintainer review and full GitLab CI. Before adoption, qualify the batched parser with grouped and distinct reports, request order and per-root unchecked sort-elimination diagnostics. |
| [33](docs/implementation/upstream-prs.md#upstream-33) | `riscv/sail-riscv` — Trap illegal vector-memory EMUL combinations before dependent assertions | High | [Reference](https://github.com/riscv/sail-riscv/issues/1800) | **TBD** | Reproduce the retained integer-memory cases, then coordinate a narrow legality-before-assertion repair under issue 1800 with valid controls and preserved capability fault ordering. |
| [34](docs/implementation/upstream-prs.md#upstream-34) | `YosysHQ/riscv-formal` — Add generator-backed Zicond instruction models | High | [#69](https://github.com/YosysHQ/riscv-formal/pull/69) | Open | Track upstream review and workflow approval. Compare both upstream models with the curated Sail clause and [R2's candidate results](docs/assurance/rtl-cosimulation-harness.md#permutation-and-conditional-zero-register-result-candidates) before replacing local logic. |
| [35](docs/implementation/upstream-prs.md#upstream-35) | `secure-compilation/SECOMP` — Repair inconsistent robust-security premises and the theorem join | High | [Reference](https://github.com/secure-compilation/SECOMP/issues/21) | **TBD** | Coordinate a staged repair using the actual component theorems and explicit source-context guarantees; retain nonlinkable and degenerate-context counterexamples before considering proof reuse. |
| [36](docs/implementation/upstream-prs.md#upstream-36) | `secure-compilation/SECOMP` — Replace the false admitted back-translation bridge step_fix_fix | High | [Reference](https://github.com/secure-compilation/SECOMP/issues/26) | **TBD** | Agree on a semantics/proof repair covering required programs and adversarial contexts, preserve the reported counterexamples, and keep any narrower theorem restrictions explicit during U-25 qualification. |
| [37](docs/implementation/upstream-prs.md#upstream-37) | `WebAssembly/spec` — Correct the Core 3.0 administrative-frame typing rule | High | [#2226](https://github.com/WebAssembly/spec/pull/2226) | Open (merge conflict) (watch) | Compare the merged PR 2357 rule with the [Q34g source](docs/implementation/contracts/wasm-execution.md#shared-upstream-corpus). Qualify nested frames, explicit returns and wrong result types before relying on generated rules or proofs. |
| [38](docs/implementation/upstream-prs.md#upstream-38) | `WebAssembly/spec` — Make memory64/table64 corpus generators exercise 64-bit indices | High | [#2177](https://github.com/WebAssembly/spec/pull/2177) | Open (merge conflict) (watch) | Reconcile the conflicting generator changes with the selected corpus. Check decoded memory and table widths and mixed-width refusals in Q34g's single manifest before counting 64-bit coverage. |
| [39](docs/implementation/upstream-prs.md#upstream-39) | `rocq-prover/rocq` — Reject forged delta aliases in compiled proof libraries | High | [#22456](https://github.com/rocq-prover/rocq/pull/22456) | Merged (watch) | Follow R-1 for release carriage and qualify the hotfix and current proof-gate refusals before prover adoption. The merged 9.3.1 bundle omits this fix. |
| [40](docs/implementation/upstream-prs.md#upstream-40) | `mit-plv/fiat-crypto` — Prove and correct Bernstein-Yang generated contracts | High | [#2413](https://github.com/mit-plv/fiat-crypto/pull/2413) | Draft (watch) | Coordinate review of the draft and narrower overlapping repairs as one work item, resolve outstanding upstream checks, and qualify discharged contracts, assumptions and exact regenerated output before extending local emission or inversion claims. |
| [41](docs/implementation/upstream-prs.md#upstream-41) | `WebAssembly/spec` — Exercise relaxed-dot intermediate i16 overflow | High | [#2228](https://github.com/WebAssembly/spec/pull/2228) | Open (watch) | Qualify both exact DET dot results at [Q34g's selected revision](docs/implementation/contracts/wasm-execution.md#shared-upstream-corpus). Require corrected expectations and a passing interpreter replay before using this PR's fixtures. |
| [42](docs/implementation/upstream-prs.md#upstream-42) | `rems-project/sail` — Sign the data operand for SystemVerilog arithmetic right shift | High | [#1830](https://github.com/rems-project/sail/pull/1830) | Merged (watch) | Qualify the merged signedness fix at the selected SV compiler revision for R-15-090. Compare generated RV32 and RV64 shifts with Sail execution before relying on the emitter for formal equivalence. |
| [43](docs/implementation/upstream-prs.md#upstream-43) | `WebAssembly/spec` — Specify signed zero for floating zero times finite nonzero | High | [#2308](https://github.com/WebAssembly/spec/pull/2308) | Merged (watch) | Qualify Q34g's selected Core 3.0 starting revision with both operand orders, signs, f32/f64 and applicable SIMD regressions. |
| [44](docs/implementation/upstream-prs.md#upstream-44) | `WebAssembly/spec` — Preserve bounds premises for SpecTec slices and update paths | High | [Reference](https://github.com/WebAssembly/spec/issues/2196) | **TBD** | Coordinate the existing branches under issues 2196 and 2301. Qualify emitted nested-path bounds and exclusive trapping for invalid stores at Q34g's selected semantic edition. |
| [45](docs/implementation/upstream-prs.md#upstream-45) | `mit-plv/fiat-crypto` — Make archive-build import generation complete or fail explicitly | Medium | [Reference](https://github.com/mit-plv/fiat-crypto/issues/1626) | **TBD** | TBD: contribute the retained archive/index reproducer to issue 1626 and agree deterministic complete import generation or an explicit refusal when required Git metadata is absent. |
| [46](docs/implementation/upstream-prs.md#upstream-46) | `logsem/machine_utils` — Add a license to the cerise and griotte sources | High | [#4](https://github.com/logsem/machine_utils/pull/4) | Open | Await the authors' decision; after a grant covers the selected cerise and griotte revisions, record it in THIRD-PARTY.md before any replay or incorporation. |
| [47](docs/implementation/upstream-prs.md#upstream-47) | `rocq-prover/rocq` — Allow named axioms with -axiom-free | n/a | [#22668](https://github.com/rocq-prover/rocq/pull/22668) | Open | Await maintainer review and full upstream CI on master; qualify exact-name matching, sealed and non-rechecked dependency contexts, and retained unsafe-feature refusals before adoption. Keep FreeHold's exact assumption-set audit. |
| [48](docs/implementation/upstream-prs.md#upstream-48) | `CHERIoT-Platform/cheri-rust` — Preserve address and capability sizes in constant-aggregate codegen | High | [Reference](https://github.com/CHERIoT-Platform/cheri-rust/issues/293) | **TBD** | Coordinate the constant-aggregate size repair under issue 293; reproduce the donor failure, qualify correct lowering or a safe fallback, and add integer/capability-field, provenance and unequal-width layout controls for the selected Rust adaptation. |
| [49](docs/implementation/upstream-prs.md#upstream-49) | `rems-project/sail` — Check Sail bitvector primitive translation to SMT | High | [#1863](https://github.com/rems-project/sail/pull/1863) | Open (watch) | Resolve the upstream Rocq documentation and test report failures before relying on the head. Compare fixed, variable and zero-width encodings with Sail evaluation, record fallback use and replay candidates 28 and 29 separately. |
| [50](docs/implementation/upstream-prs.md#upstream-50) | `WebAssembly/spec` — Require a nonempty set of host-call outcomes | High | [#2280](https://github.com/WebAssembly/spec/pull/2280) | Open (watch) | At Q34g-i reconcile the prose with the selected Core rules. In Q34g-iii reject an empty outcome set, accept a void return and a trap, and check every allowed outcome through suspend, resume and cancellation. |
| [51](docs/implementation/upstream-prs.md#upstream-51) | `WebAssembly/spec` — Exercise v128 across mixed-width control flow | High | [#2371](https://github.com/WebAssembly/spec/pull/2371) | Open (watch) | Replay the proposed fixtures against the selected Core edition before adding eligible cases to the [Q34g-i corpus](docs/implementation/contracts/wasm-execution.md#shared-upstream-corpus). Compare stack types, scalar order and exact vector bits in Q34g-ii through iv. |
| [52](docs/implementation/upstream-prs.md#upstream-52) | `AeneasVerif/charon` — Limit control-flow duplication at labelled early exits | Medium | [#1639](https://github.com/AeneasVerif/charon/pull/1639) | Open (watch) | Check upstream build evidence and the [selected export mode](docs/assurance/proof-reuse/languages.md#mir-extraction-and-c-lowering) at R-18-015. Compare block growth and behavior on a bounded chain with early breaks, shared writes and a panic edge. |
| [53](docs/implementation/upstream-prs.md#upstream-53) | `AeneasVerif/eurydice` — Preserve storage and lengths in slice-to-array conversion | Medium | [#481](https://github.com/AeneasVerif/eurydice/pull/481) | Open (watch) | At R-18-015 replay short, exact and long inputs through MIR, Charon and generated C. Require independent owned storage, visible mutation through the borrowed view, correct borrow end and the expected error or unwrap panic. |
| [54](docs/implementation/upstream-prs.md#upstream-54) | `WasmCert/WasmCert-Rocq` — Prove block updates for list-backed memory | High | [Reference](https://github.com/WasmCert/WasmCert-Rocq/blob/c57efcb7d9948e9b4ba557fbf7eb6aa8908dfed9/theories/memory.v#L209-L243) | **TBD** | At [Q34g entry](PLAN.md#wasm-delivery) compare the corrected upstream revision under U-15. Propose a transparent `BlockUpdateMemory` over lists, prove all five laws and audit assumptions on a specialized interpreter theorem before Q34g-v relies on it. |
| [55](docs/implementation/upstream-prs.md#upstream-55) | `MetaRocq/metarocq` — Coordinate an executable PCUIC guard and preservation proofs | High | [Reference](https://github.com/MetaRocq/metarocq/blob/1e7e0c8d8f7ece44be1a151073c091c30508cb2b/pcuic/theories/PCUICGuardCondition.v#L20-L60) | **TBD — issue proposal** | Identify the [guard prototype](docs/assurance/proof-reuse/languages.md#rocq-guard-specification-and-reimplementation) and its licence with the researchers before proposing changes. Map its laws to the selected checker and offer the smallest missing proof after the [M6.2b-0b decision](PLAN.md#cic-delivery). |
| [56](docs/implementation/upstream-prs.md#upstream-56) | `MetaRocq/vo-checker` — Read Rocq 9.3 proof bodies for comparison with quotation | Medium | [Reference](https://github.com/MetaRocq/vo-checker/blob/0034793c959e53458d4acc29efb513d66e9fa9cd/README.md) | **TBD** | Compare direct quotation with the `.vo` route on the same recursive proof at M6.2b-0a. Pursue a versioned 9.3 reader only if it reduces export work. Retain M6.2b-0b-iii's [wire and budget proofs](docs/assurance/cic-checker-qualification.md#bounded-wire-and-arena-contract). |
| [57](docs/implementation/upstream-prs.md#upstream-57) | `AeneasVerif/charon` — Distinguish address width from capability storage in MIR export | Medium | [Reference](https://github.com/AeneasVerif/charon/blob/f981ec142c425fd41aa6b1087112af0cb55c9409/charon/src/ast/items/layout.rs#L538-L565) | **TBD — issue proposal** | At R-18-015 compare rustc and Charon layouts for the [borrowed slice](docs/assurance/proof-reuse/languages.md#mir-extraction-and-c-lowering), a pointer aggregate and integer fields. Propose distinct widths only on a reproduced export mismatch, separate from candidate 48's codegen failure. |
| [58](docs/implementation/upstream-prs.md#upstream-58) | `tyfkda/xcc` — Emit an optional deterministic Wasm link map | Medium | [Reference](https://github.com/tyfkda/xcc/blob/465449dbfa2be73b8d9bd867f7c8b9af76d27438/src/wcc/wasm_linker.c#L409-L443) | **TBD** | At Q34h-ii trial an opt-in map of final data addresses, sizes and symbol indices. Require repeatable output and byte-identical modules with the option on and off. Q50c must reject a changed map against the [independent layout](docs/implementation/contracts/application-host.md#detached-object-evidence). |
| [59](docs/implementation/upstream-prs.md#upstream-59) | `Froleyks/certifaiger` — Retain independently replayable equivalence certificates | Medium | [Reference](https://github.com/Froleyks/certifaiger/blob/b540f0c595f07fc4e66c2f7e12de9ad97ce56888/README.org#L63) | **TBD — issue proposal** | At [Q50k](PLAN.md#production-security-qualification) trial the existing LRAT path first. Propose optional export only for missing evidence, pairing each obligation's inputs, CNF and proof with stable identifiers. |
| [60](docs/implementation/upstream-prs.md#upstream-60) | `Stranger6667/jsonschema` — Skip unreachable references in then and else without if | n/a | [#2057](https://github.com/Stranger6667/jsonschema/pull/2057) | Merged | Keep the [split validator](tools/jsonschema-rs.md#rust-only-qualification) until caller decisions, offline resolution and ordered diagnostics agree. Complete the hosted comparison and census replay under the [dependency contract](PLAN.md#dependency-review-implementation). |
| [61](docs/implementation/upstream-prs.md#upstream-61) | `riscv/sail-riscv` — Check BF16 widening legality before asserting the destination width | High | [#2115](https://github.com/riscv/sail-riscv/pull/2115) | Merged (watch) | Qualify the [guard repair](docs/implementation/upstream-adoption.md#bf16-widening-legality) with the model gates. Keep M-class profile enablement and the separate [vector memory checks](docs/implementation/upstream-prs.md#upstream-33) independent. |
| [62](docs/implementation/upstream-prs.md#upstream-62) | `riscv/sail-riscv` — Exercise the reserved BF16 widening group and inactive scalar | Medium | [#2208](https://github.com/riscv/sail-riscv/pull/2208) | Open (watch) | Keep the [local guard test](docs/implementation/upstream-prs.md#upstream-61) paired with legal e16,m4. Compare any revised upstream cases without importing floating-point CSRs or changing the ISA profile. |
| [63](docs/implementation/upstream-prs.md#upstream-63) | `riscv/sail-riscv` — Restore the encoded source order for widening vector multiply-add | Medium | [#2205](https://github.com/riscv/sail-riscv/pull/2205) | Open (watch) | Compare independent instruction words with distinct sources against decode, assembly and re-encoding for all four `FWVVMATYPE` mnemonics. Preserve execution and overlap checks. |
| [64](docs/implementation/upstream-prs.md#upstream-64) | `riscv/sail-riscv` — Use the scalar key group size for vector AES .vs instructions | High | [#2206](https://github.com/riscv/sail-riscv/pull/2206) | Open (watch) | Compare `.vs` with an odd, disjoint key register and aligned LMUL=2 destination at VLEN ≥ 128. Check true overlap, misalignment and legal `.vv` in-place use. Limit adaptation to the retained AES instructions. |
| [65](docs/implementation/upstream-prs.md#upstream-65) | `YosysHQ/riscv-formal` — Isolate signed division and remainder from unsigned result selection | High | [#70](https://github.com/YosysHQ/riscv-formal/pull/70) | Open (watch) | Compare with [PR 61](docs/implementation/upstream-prs.md#upstream-25) using the [R2 result fixture](docs/assurance/rtl-cosimulation-harness.md#rv64m-register-result-candidates). Require low-word zero tests for both remainders, including [REMUW](docs/implementation/upstream-prs.md#upstream-31), before selecting a pin. |
<!-- upstream-backlog:end -->

## Upstream adoption recommendations

The [merged-upstream review](docs/implementation/upstream-merged-review.md) owns dated source findings and local-consumer evidence. These actions retain existing implementation owners, qualification boundaries and tracker scope; they add no submission or implementation allowance.

### Recommended order

1. Retain the [indexed-store regression](docs/implementation/upstream-adoption.md#local-qualification) and qualify [BF16 widening](docs/implementation/upstream-prs.md#upstream-61). Qualify repaired Wasm numeric fixtures before freezing the interpreter corpus.
2. Trial CHERIoT Rust's existing calling conventions/attributes and newer pointer-width GVN correction for compiler adaptation; [the donor survey](docs/assurance/proof-reuse/languages.md#cheriot-rust-selected-functional-capability-aware-compiler-baseline) inventories them.
3. Trial Sail dependent-pair emission/configuration refusal at Q35, and coherent Stdlib-bits APIs before more retired-interface glue. Katamaran supplies a method reference across a different protection boundary.
4. Qualify assertion enablement/locking in the real-core harness; evaluate Mocha AXI collection at fabric binding.
5. Include Rocq inspection/checking changes in existing prover qualification; retain trust boundaries for optional certificate/compiler-pass experiments.

### Model and hardware

| Evidence | Next action and boundary |
| --- | --- |
| [Indexed segment-store overlap legality](docs/implementation/upstream-merged-review.md#model-and-hardware) | Carry the [implemented overlap and fault-order controls](docs/implementation/upstream-adoption.md#local-qualification) through Q35 model reconciliation. The [memory EMUL checks](docs/implementation/upstream-prs.md#upstream-33) remain separate. |
| [A smaller vector-length representation](docs/implementation/upstream-merged-review.md#model-and-hardware) | Trial `vl`, prove representation agreement and zero-extend at CSR/external interfaces. Preserve the intentional `vstart` exclusion; wholesale register-block import would change the machine. |
| [Assertion controls that cannot be switched off by the design](docs/implementation/upstream-merged-review.md#model-and-hardware) | Extend the [frame writer's assertion lock](docs/implementation/upstream-adoption.md#local-qualification) to R2's real-core harness. Reconcile imported assertions and verify that a failing property still fires after an attempted disable. |
| [AXI request, response and completion observation](docs/implementation/upstream-merged-review.md#model-and-hardware) | At R1c-ii fabric binding, compare donor UVM analysis ports before new collection; qualify simulator compatibility or adapt their collection/protocol design to Verilator. Add capability tags, delegated-window identity, reset/cancellation and landed-write/window-close semantics. AXI response alone proves neither persistence nor revocation completion. |
| [Failing explicitly on unlowered formal checks](docs/implementation/upstream-merged-review.md#model-and-hardware) | Include this refusal in formal-frontend minimum-feature/regression qualification, retaining separate property-preservation checks. |
| [Concurrency-interface v2](docs/implementation/upstream-merged-review.md#model-and-hardware) | Review backend, runtime and outcome interfaces together. The [newer emitter](docs/implementation/upstream-prs.md#upstream-16) can read CHERI settings. Prove standalone tag and data effects before adopting an adapter. Keep the canonical V1 comparison intact. |

### Proof interfaces and compiler construction

| Evidence | Next action and boundary |
| --- | --- |
| [Broader Rocq dependent-pair emission](docs/implementation/upstream-merged-review.md#proof-interfaces-and-compiler-construction) | Compare pair types, witnesses, projections and reordered binders with the frozen target before extending compatibility. Replay strict whole-term compilation and exact assumptions. Q35p's tag outcomes and strict notation repair remain separate. |
| [Reject inconsistent instantiated configurations](docs/implementation/upstream-merged-review.md#proof-interfaces-and-compiler-construction) | Qualify violating/valid configurations in the next Sail candidate; establish whether the frozen instantiation path exercises this check before alleging a local defect. Preserve constraints and authored validation. The date is a commit date, not a verified merge timestamp. |
| [A common Stdlib-bits word theory across the lowering stack](docs/implementation/upstream-merged-review.md#proof-interfaces-and-compiler-construction) | Qualify one immutable four-project closure and a real descriptor/frame client before more old-interface glue. Compare behavior and audit proof-setting changes. No independent package update, relaxed prover lock or inferred CHERI target/Clight transport. Dates describe landed source history, not verified PR merge times. |
| [Reasoning about known M-mode code through a universal contract](docs/implementation/upstream-merged-review.md#proof-interfaces-and-compiler-construction) | Compare through Q35m/Q35k and the machine-logic owner. Donor known-M/unknown-S/U separation relies on privilege/PMP; local all-M-mode code uses capabilities, preventing direct rule reuse. Strict compatibility, CHERI adequacy and canonical-Sail agreement remain separate. |
| [ANF assumptions and a Wasm invariant bridge](docs/implementation/upstream-merged-review.md#proof-interfaces-and-compiler-construction) | Inspect changed statements and complete dependency assumptions, then replay IPC clients under oracle qualification. Neither end-to-end Wasm compilation nor a resident compiler follows. |
| [C-implemented constants and box duplication](docs/implementation/upstream-merged-review.md#proof-interfaces-and-compiler-construction) | Optional producer/consumer experiment only when needed. Passes supply no proof-chain credit or deferred-release qualification without a separate audit. |
| [Capability-aware Rust calling conventions and named authority interfaces](docs/implementation/upstream-merged-review.md#proof-interfaces-and-compiler-construction) | Trial implementation/UI/codegen regressions for R-18 compiler work. Adapt RV32E/64-bit-capability assumptions to frozen RV64 representation, ABI, sentries and MMIO authority. Experimental conventions establish no complete compartment system. |
| [Use address width in pointer simplification](docs/implementation/upstream-merged-review.md#proof-interfaces-and-compiler-construction) | Replay constant-pointer/provenance controls at the intended RV64 layout before compiler selection. Keep candidates 12/13's ABI/CTFE issues separate. |

### Wasm, cryptography and compute

| Evidence | Next action and boundary |
| --- | --- |
| [Official relaxed-SIMD and interpreter repairs](docs/implementation/upstream-merged-review.md#wasm-cryptography-and-compute) | Qualify the rules, interpreter and fixtures at the [PR 2318 baseline](docs/implementation/contracts/wasm-execution.md#shared-upstream-corpus). Preserve distinguishing NaNs, rounding boundaries, UTF-8 refusals and both deterministic dot choices. Reconcile the [older overflow cases](docs/implementation/upstream-prs.md#upstream-41) with those choices. |
| [A legal boundary-slice evaluation case](docs/implementation/upstream-merged-review.md#wasm-cryptography-and-compute) | Add evaluator end/empty-slice regressions under Q34g tool/source qualification. Candidate 44's missing bounds premises and nested update paths remain separate. |
| [A verified P256 inversion implementation](docs/implementation/upstream-merged-review.md#wasm-cryptography-and-compute) | Compare implementation/theorem assumptions with the consumer before choosing generation/lowering. It proves neither current generated Bernstein–Yang divstep output nor target timing. Candidate 40's draft contract repair remains unresolved. |
| [Basic BF16 arithmetic and signaling-NaN classification](docs/implementation/upstream-merged-review.md#wasm-cryptography-and-compute) | Retain the [exhaustive classifier control](docs/implementation/upstream-adoption.md#local-qualification) on the [vendored SoftFloat revision](THIRD-PARTY.md#vendored-and-redistributed-here). Qualify arithmetic, signaling NaNs, rounding and FMA double-rounding boundaries separately, distinguishing library flags from the model's discarded flags. |
| [Correct integer div/rem lowering](docs/implementation/upstream-merged-review.md#wasm-cryptography-and-compute) | Add exact-width signed div/rem and defined `x/x` cases to the common pilot; qualify LLVM/pass closure and source UB policy. Selected 7.2 already contains barrier-tail/load-rematerialization #2269: reuse regressions without claiming a missing backport. |
| [More discriminating compute conformance results](docs/implementation/upstream-merged-review.md#wasm-cryptography-and-compute) | Use corrections in Q30b's frozen fixtures; skips supply no pass. Retain one corpus and separate semantic/certificate duties; CTS success supplies no admission. |
| [Explicit subgroup-width assumptions](docs/implementation/upstream-merged-review.md#wasm-cryptography-and-compute) | Use donor cases against fixed-32/physical-vector-lane assumptions in a future HIP extension. Subgroups need their own source semantics and frozen membership; no new runtime or expanded pilot is authorized. |

### Proof inspection and host tools

| Evidence | Next action and boundary |
| --- | --- |
| [Round-trip checked printing](docs/implementation/upstream-merged-review.md#proof-inspection-and-host-tools) | At prover adoption, trial strict mode on bounded declarations; make `reversible-printing` fallback warnings fatal. Qualify naming/universe limits and elaboration cost. Universe-ignoring modes are weaker. Preserve exact assumptions, complete native census and body/universe comparisons. |
| [Inspection and size limits](docs/implementation/upstream-merged-review.md#proof-inspection-and-host-tools) | Include exact regressions in existing prover release/backport qualification. Large-object loading alone establishes neither acceptable memory/runtime nor complete assumptions. |
| [Conversion-height control and diagnostics](docs/implementation/upstream-merged-review.md#proof-inspection-and-host-tools) | Only trial a separately pinned/audited candidate after establishing a conversion bottleneck. Preserve statement/assumption readings and recursive kernel checks. Measure only on CI; no speedup is assumed. |
| [Replayable SMT proof interfaces](docs/implementation/upstream-merged-review.md#proof-inspection-and-host-tools) | Try a frozen finite obligation only if it needs this theory coverage. Bind query, declarations, assumptions and incremental scope; reject partial/unsupported results. Lean/F* checking and native decoding have distinct qualification boundaries, supply no Rocq admission and do not replace LRAT. |
| [Unsigned CLI rejection](docs/implementation/upstream-merged-review.md#proof-inspection-and-host-tools) | Keep the [parser controls](docs/implementation/upstream-adoption.md#local-qualification) in the fresh hosted model build against the [selected CLI11 source](THIRD-PARTY.md#fetched-at-build-time). The separate floating-point NaN range fix has no identified CLI consumer. |
| [Already-installed capabilities and immature additions](docs/implementation/upstream-merged-review.md#proof-inspection-and-host-tools) | Keep the existing behavior; evaluate mature lockfile audits when available. |

### Consume upstream and contribute the portable remainder

| Comparison seam | Consumption and possible contribution |
| --- | --- |
| Sail emitter and support library | Consume emitter capabilities while retaining strict syntax, notation and exact assumptions. Candidates 17/18 own portable source/backend changes; 16 owns tag outcomes. Coordinate rather than duplicate proposals or weaken the local term. |
| Curated vector semantics | Consume segment-overlap legality while preserving frozen CHERI fault order. Candidate 33 owns legality-before-assertion. Separate portable regressions from capability semantics absent in the donor. |
| Native proof inspection | At qualified adoption, replace only equivalent workaround behavior with merged checker/module printing. Candidates 4/10/19/22/32 own related changes. Retain stronger census/sealed-field checks until equivalence; contribute reduced regressions for residual generic defects. |
| Fiat-Crypto archive builds | Consume generator/proofs, retaining the [local source/index refusal](docs/implementation/fiat-crypto-emission.md#current-2026-12-24-emission-and-replay). Candidate 45 proposes complete archive imports or explicit refusal; contribute that behavior while keeping the generator. |
| Rust ABI, MMIO and shared objects | Start from selected donor mechanisms. For generic layout, tag-preservation or permission defects, produce reduced Rust/Rust or Rust/C regressions and coordinated fixes. Separate candidates 12 and 13's ABI and CTFE gaps from [aggregate codegen](docs/implementation/upstream-prs.md#upstream-48) and [MIR export](docs/implementation/upstream-prs.md#upstream-57). |
| Hardware and compute restrictions | Cache absence, all-M-mode capabilities, bespoke format and excluded subgroup/JIT surfaces are intentional adaptations. Deleting donor features is no generic improvement; contribute portable AXI/lowering corrections only when comparison demonstrates them. |
