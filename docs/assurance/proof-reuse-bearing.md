# Proof-reuse bearing record

*Q27b's deliverable in [the implementation plan](../../PLAN.md#12-build-order-milestones-and-execution-state). For each qualified source in the [proof reuse inventory](proof-reuse.md), this record identifies a local consumer and any work it would remove, or explains why none is selected. The [subject records](proof-reuse/) group sources by obligation family and record individual review dates. The [unassigned proof map](unassigned-proof-map.md) groups work by obligation. No row changes an estimate or justifies a new plan item by itself.*

## How to read a row

- **One source and one consumer per row.** Duplicate sources or multiple consumers in a row are defects.
- **A consumer must be an open plan item or a proof-map [next slice](unassigned-proof-map.md#7-the-next-slices).** Verify its ID before adding a row; remove IDs that resolve to neither.
- **The third column identifies work removed, or explains why none is removed.** A qualified starting point can help a consumer without reducing its estimate. Propose repricing only when a newly qualified source removes a named sub-obligation; an existing starting point earns no second discount, and a survey measures no productivity gain.
- **A `none` consumer has one primary reason:** **taken**, already used by a landed item or artifact; **refused**, prohibited by a cited register entry; **uncelled**, its obligation has no open plan item or proof-map slice; **unaimed**, no local consumer is proposed; **unread**, source terms are unread or absent, so reuse cannot be proposed. If several apply, use the reason supporting the subject record's disposition and mention others in the explanation.
- **Keep the consumer's detailed reuse note in its plan item**, under the [checklist conventions](../../PLAN.md#checklist-conventions). This record supplies the source-to-consumer mapping and reasons for selecting no consumer.

<a id="which-sources-the-sweep-added-and-the-predicate-that-decides-it"></a>

## Consumer selection

The tables resolve sources to existing consumers. Source qualification and the
consumer's reuse note establish their present fit; a source's addition date does
not establish availability, acceptance or productivity. The subject records own
editions, terms and theorem scope.

## Foundations: the certified-search family

[Q27a](../../PLAN.md#12-build-order-milestones-and-execution-state) records the certified-search alternatives and selects none of the Rocq-side candidates as an implementation starting point. The rows below retain that disposition for each source.

| Source | Consumer | What it would remove, or the ground |
| --- | --- | --- |
| [F06 FznDrcpCheck and DRCP](proof-reuse/foundations.md#f06-fzndrcpcheck-and-the-drcp-proof-system-reference) | none · refused | The [placement disposition](../background/architectural-alternatives.md#certified-placement-and-infeasibility-no-new-certificate-machinery) declines new certificate machinery on present evidence. R-05-016 excludes acceptance on an external verdict; R-05-011c rules out a checker-count argument. A kernel-checked proof-producing route still owes that disposition's reopening conditions. |
| [F07 VeriPB and CakePB](proof-reuse/foundations.md#f07-veripb-and-cakepb-reference) | none · refused | The verified half is HOL4's, so R-05-020's first condition fails before its yield is weighed and no bridge is proposed. |
| [F08 LRAT's two certified checkers](proof-reuse/foundations.md#f08-lrat-and-its-two-certified-checkers-reference) | none · refused | The same no-new-checker refusals reach the Rocq checker, whose own terms are unread besides, it being distributed as an archive from a page stating none. |
| [F09 the Lean certificate checkers](proof-reuse/foundations.md#f09-the-lean-certificate-checkers-unqualified-lead) | none · refused | Lean, so R-05-020's first condition fails, and F05 already states that this inventory introduces no Lean trust language. |
| [F10 SCIP's exact mode and VIPR](proof-reuse/foundations.md#f10-scips-exact-mode-and-vipr-certificates-unqualified-lead) | none · refused | R-05-104 deleted the ILP machinery rather than retargeting it, which reaches this mixed-integer route directly. |
| [F11 pseudo-Boolean proof logging](proof-reuse/foundations.md#f11-pseudo-boolean-proof-logging-in-solvers-reference) | none · unaimed | The record is a reference for the shape of the certificates the checkers above consume rather than for any theorem, and it names no local consumer. |

## Cryptography

| Source | Consumer | What it would remove, or the ground |
| --- | --- | --- |
| [Jasmin's compiler theorem](proof-reuse/crypto.md#jasmins-compiler-theorem-and-what-it-leaves-trusted) | none · unaimed | The record's own disposition is the boundary against which the Formosa entries are read; it acquires no source and proposes no local consumer. |

## Systems and security

| Source | Consumer | What it would remove, or the ground |
| --- | --- | --- |
| [RefinedProsa](proof-reuse/systems.md#sys-refinedprosa-a-response-time-bound-joined-to-the-c-scheduler-that-earns-it) | **Q49e-ii** | Compare the C trace-to-schedule join with the executed copy-ring visits. R-11-006 supplies the cyclic schedule check and local service bounds remain required. |
| [Interactive timing](proof-reuse/systems.md#sys-interactive-timing-event-bounds-at-machine-code) | **Q49e-ii** | Compare a bound between named external events through compiled code. Machine refinement and the finite timing premises remain local. |
| [VeriRT](proof-reuse/systems.md#sys-verirt-timed-distributed-refinement) | **Q23d** | Compare traces for a declared link hop. Link skew, phase, service and member correspondence remain local. |
| [HLS-derived timing](proof-reuse/systems.md#sys-hls-wcet-extracting-core-latencies) | **U-08** | Use an independently derived timing model to challenge the local occupancy and stall assumptions where a source correspondence exists. The producer's bounds establish no local latency. |
| [Tulip](proof-reuse/systems.md#sys-tulip-permissioned-state-machines) | **Q49e-iii** | Compare ownership of a completed history prefix with the rights to append and retire. The resident-read implementation, callback effects and persistence proof remain local. |
| [Welder](proof-reuse/systems.md#sys-welder-compositional-reconciliation) | **Q23** | Expose progress premises at each dependency. A phase change consumes an eligible authenticated step and the local bound derives from admitted visits and costs. |
| [SYS-LILO](proof-reuse/systems.md#sys-lilo-fair-refinement-for-liveness-and-not-an-iris-instance) | none · unread | The mechanization's own terms are unread, which the record states must be settled before any adaptation is proposed; [the literature disposition](../implementation/static-memory/literature.md)'s adapted service boundary is already in the landed bounded resource contracts. |
| [SYS-PARCAS](proof-reuse/systems.md#sys-parcas-work-and-span-credits-for-fork-join-cost) | none · unaimed | The record's own head states there is no local consumer for its parallelism model: the platform admits no fork-join parallelism, and R-11-006's interval check decides admission over measured per-slot bounds rather than over a logic's credits. |
| [SYS-IRISFIT](proof-reuse/systems.md#sys-irisfit-heap-space-bounds-and-the-distinction-that-survives-the-collector) | none · taken | The distinction that transfers, logically dead storage against storage the platform may rebind, is already in the landed resource reports; the collector is the part that does not transfer and this platform acquires none. |
| [SYS-MEMMGR](proof-reuse/systems.md#sys-memmgr-a-resource-aware-allocator-specification-under-reciprocal-terms) | none · taken | The record states that the bounded resource interface adopts its resource-aware specification discipline using checked fixed backing; under the standing policy against reciprocal tracked source the LGPL development stays a specification reference and not an import. |
| [SYS-STARMALLOC](proof-reuse/systems.md#sys-starmalloc-a-hardened-allocator-whose-assumptions-this-target-does-not-have) | none · unaimed | R-04-003 removes the guard-page mechanism and leaves the other three standing, and the record states that none of them answers a local obligation. |
| [SYS-IRON](proof-reuse/systems.md#sys-iron-precise-resource-accounting-with-an-unread-licence) | none · unread | The record's own head is that the licence is unread so no reuse may be proposed, neither the upstream repository nor the ACM artifact having answered this lane. |
| [SYS-RCU](proof-reuse/systems.md#sys-rcu-epoch-based-reclamation-under-relaxed-memory) | none · refused | Every algorithm in the development rests on compare-and-swap and retry, which R-15-026 deletes from the decode surface, R-15-242 excludes by name and R-15-030 forbids inside any WCET bound; Peterson's mutex is refused on its spin loop alone. |
| [SYS-HAZPTR](proof-reuse/systems.md#sys-hazptr-hazard-pointer-validation-by-immutability) | none · refused | The record states that SYS-RCU's exclusion grounds apply identically, and the retire-list discipline it validates is the reuse question R-08-046 answers statically instead. |
| [SYS-LEAF](proof-reuse/systems.md#sys-leaf-temporary-sharing-without-surrendering-ownership) | none · taken | Named temporary holders and the recovery of exclusive reuse are already in the landed bounded contract API; paper and current tree are different editions besides, which any later adaptation chooses between deliberately. |
| [SYS-NEXTGEN](proof-reuse/systems.md#sys-nextgen-frame-clearing-ghost-updates-from-a-tree-that-grants-nothing) | none · unread | The mechanization repository grants no rights at all, so nothing may be copied or adapted from it until its authors supply a grant. |
| [SYS-MIXTRIS](proof-reuse/systems.md#sys-mixtris-mixed-choice-multiparty-session-reasoning) | none · unread | No licence file inside the frozen deposit is read, and R-05-018b's qualification rule governs a session logic here exactly as the register already applies it to Actris. |

## Languages and compilers

| Source | Consumer | What it would remove, or the ground |
| --- | --- | --- |
| [RustCompCert](proof-reuse/languages.md#rustcompcert-a-rust-front-end-over-compcerto-on-compcerts-terms) | none · uncelled | It is a comparator for R-18-015's front-end-over-MIR shape, and R-18-014's certifying Rust compiler, which that shape belongs to, is net-new and [carries no cell](unassigned-proof-map.md#8-mandatory-work-outside-the-priced-total); its terms are non-commercial besides. |
| [Cogent and Dargent](proof-reuse/languages.md#cogent-and-dargent-certified-refinement-through-a-declared-data-layout) | **U-10** | Nothing. It is the closest published layout-refinement result to R-05-083's obligation, which is U-10's subject, but the prover is Isabelle/HOL, so the method transfers and the proof terms do not: U-10 still owns the declaration, the generator and the generated check in full. The range does not move. |
| [Lean-MLIR](proof-reuse/languages.md#lean-mlir-peephole-rewriting-proved-once-per-rewrite) | none · uncelled | M1.6 is landed, and the lowering work its rewriting discipline would inform belongs to R-18-014's second compiler, which carries no cell. |
| [Pyrosome verified e-graphs](proof-reuse/languages.md#pyrosome-verified-e-graphs-reflective-equality-saturation-for-modular-compiler-proofs) | **M1.3** | Nothing. Rocq-native reflective equality saturation, per-source-rule modular obligations with explicit value/effect restrictions, and cost-annotated minimal-residual extraction inform build-time equational rewrite and lowering proofs for M1.3 and the unpriced R-18-014/R-18-015 lowering work (plus U-26 trace normalization and repair diagnostics), without supplying a CompCert C/CHERI backend proof, robust preservation, locked-prover build or native assumption audit. The range does not move. |
| [Peregrine](proof-reuse/languages.md#peregrine-a-middle-end-whose-new-legs-are-the-unverified-ones) | **M6.2b-i** | Nothing. The verified parts it composes are inherited from MetaRocq, which this inventory already holds and M6.2b's own bullet names, and what Peregrine adds is unverified, its own Rocq source extracted by Rocq's legacy unverified extraction; the record places it as an engineering shape rather than a theorem. An existing start-from receives no second discount. The range does not move. |
| [VerusBelt](proof-reuse/languages.md#verusbelt-a-semantic-foundation-for-a-subset-of-verus-not-for-verus) | none · uncelled | R-18-018's fourth sub-deliverable names VerusBelt in the register itself, so this is a held start-from the record qualifies rather than a newly available one; and the manual-proof path it grounds, R-05-081's obligation over the HAL's `unsafe`, is booked outside the priced total beside the certifying Rust compiler that carries no cell. |
| [RustHornBelt](proof-reuse/languages.md#rusthornbelt-prophecy-specifications-for-safe-apis-over-unsafe-code) | none · uncelled | The same path: its record names R-18-018's manual-proof path beside R-05-119 and R-05-121, which trace to `CJ-TAL-SOUND` in the register and are named by no open cell and no slice, and the record states that no local obligation is closed by it. |
| [Tree Borrows](proof-reuse/languages.md#tree-borrows-an-aliasing-model-that-lives-inside-simuliris) | none · uncelled | R-18-015's safe-MIR lowering is the obligation, and it carries no cell for the reason recorded at RustCompCert. |
| [Thrust](proof-reuse/languages.md#thrust-prophecy-based-refinement-typing-with-no-mechanized-metatheory) | none · unaimed | Nothing in it is machine-checked, and the record states that it supplies nothing the Rocq gate can consume. |
| [Quiver](proof-reuse/languages.md#quiver-abductive-specification-inference-with-a-foundational-output) | none · uncelled | Its companion obligation is R-18-026's filesystem refinement, whose full Iris proofs the proof map books outside the priced total; its repository licence is unread besides. |
| [Diaframe](proof-reuse/languages.md#diaframe-proof-automation-whose-output-is-still-a-kernel-checked-term) | **Q19c, canceled** | Retain the source qualification with the frozen proposal. It supplies no checked CHERI laws and no automatic discount for a future consumer. Re-entry follows the workflow contract; cancellation removes the experiment rather than claiming a reuse saving. |
| [Affect](proof-reuse/languages.md#affect-an-affine-type-and-effect-system-over-one-shot-continuations) | none · unaimed | A reference for the resource discipline a one-shot resumption needs; the record names no local statement artifact carrying that obligation. |
| [Blaze](proof-reuse/languages.md#blaze-a-relational-separation-logic-for-effect-handlers) | none · unaimed | The relational shape is the one a refinement obligation needs, and the record names no local consumer; its LGPL-3.0 text is read before any file is copied. |
| [Iris-WasmFX](proof-reuse/languages.md#iris-wasmfx-one-paper-two-artifacts-a-proposal-underneath) | none · unaimed | The record states outright that this inventory identifies no local statement artifact carrying a stack-switching or typed-continuation obligation. |
| [Program Logics a la Carte](proof-reuse/languages.md#program-logics-à-la-carte-adequacy-proved-once-effects-added-as-fragments) | none · unaimed | It speaks to R-05-020's non-duplication condition, which is a condition on admission rather than an obligation any cell owns. |
| [Interaction Trees](proof-reuse/languages.md#interaction-trees-infrastructure-whose-axioms-travel-with-it) | none · refused | Its three assumptions are in none of R-06-011's admission axioms, R-06-014's bootstrap root or R-18-031's *Ax* ledger, so a development over it owes an amendment decided at the review gate, and declaring them inside the development to pass is itself a finding against R-05-150. |
| [Corten](proof-reuse/languages.md#leads-that-do-not-supply-the-requested-closed-proof) | none · unread | The preprint names no repository, deposit or code URL, so there is no artifact to pin and no licence to read. |
| [Alive2](proof-reuse/languages.md#leads-that-do-not-supply-the-requested-closed-proof) | none · refused | It emits no re-checkable proof object, so it cannot be the existing checker that decides a producer's output under R-05-066, and R-18-019 places it as a bug-finding oracle beside the certifier and never as a second one. |

<a id="the-sources-the-sweep-re-read"></a>

## Existing source qualifications

These sources remain existing start-froms and receive no second discount.

| Source | Qualification |
| --- | --- |
| [SYS-PROSA](proof-reuse/systems.md#sys-prosa-foundational-schedulability-analysis), [SYS-LAWYER](proof-reuse/systems.md#sys-lawyer-mechanized-obligation-based-termination) and [SYS-WAITFREE](proof-reuse/systems.md#sys-waitfree-higher-order-wait-freedom-with-an-evaluated-rocq-artifact) | Publications of record with their page ranges, the archived deposits and their stated terms. |
| [RefinedRust](proof-reuse/languages.md#refinedrust-sound-refinement-typing-over-radium) | Its use, limits and licence paragraphs, against the Radium assurance route R-18-015 and R-18-018 name. |
| [Fiat-Crypto](proof-reuse/crypto.md) | The emission reading and the licence election behind the existing repository choice. |
| [EverParse](proof-reuse/parsers.md) | The front-end scope of the qualification. |
| [Sail and HW-06](proof-reuse/hardware.md) | Sail's own terms and trust boundary, and HW-06's publication of record. |
| [SMTCoq](proof-reuse/foundations.md#discovery-collections-and-search-limits) | Its supported solver list at the default branch and its CeCILL-C terms; Q27a distinguishes its reflective route from the extracted checkers and Q27c records the terms against Q3b. |

<a id="sources-the-2026-10-02-reading-added"></a>

## WebAssembly toolchains and Rocq extraction

Kiln carries no proof; [the Wasm execution contract](../implementation/contracts/wasm-execution.md#research-selection) owns its implementation qualification.

| Source | Consumer | What it would remove, or the ground |
| --- | --- | --- |
| [Scry](proof-reuse/parsers.md#scry-wasm-abstract-domains-proved-over-their-own-models) | none · unaimed | The record names no local consumer: no obligation reads an analysis verdict over Wasm, the selected execution representation elides no check, and the theorems concern scry's own models rather than the pinned semantics. |
| [F12 Ordeal](proof-reuse/foundations.md#f12-ordeal-a-certificate-checked-bit-vector-solver-reference) | none · refused | The checker's soundness is a Lean theorem, so R-05-020's first condition fails. No existing checker decides its output under R-05-066, and accepting a rewrite still needs R-05-015's kernel-checked term. |
| [Synth](proof-reuse/languages.md#synth-wasm-to-native-selection-proofs-over-an-axiomatized-target) | none · refused | R-05-085 makes Wasm no native execution target, and the axiomatized target semantics would fail R-05-164's assumption audit. The generated-model method is the derived-fact discipline this repository already applies. |
| [Encore and its benchmarks](proof-reuse/languages.md#encore-and-its-benchmarks-an-unverified-vm-route-measured) | **Q2b** | Nothing. The measurement discipline transfers to the target half Q2b owns: an independent native output oracle, a minimum-heap search, and instruction counts kept apart from cycles. The routes measured run a collector, which Q2 sets aside, and the workloads' models replace nothing [RotFirmware.v](../../proofs/RotFirmware.v) states. The range does not move. |
| [Loom](proof-reuse/languages.md#leads-that-do-not-supply-the-requested-closed-proof) | none · refused | It emits no re-checkable proof object, so it cannot be the existing checker R-05-066 needs, and no cell commissions a general Wasm-to-Wasm optimizer. |
| [SYS-GALE](proof-reuse/systems.md#sys-gale-zephyrs-primitives-re-proved-for-mechanisms-this-kernel-deletes) | none · refused | R-07-032, R-07-004 and R-07-002 delete the priorities, kernel locks and kernel allocation its primitives verify, and its ring-buffer proofs are Verus and Lean, which R-05-020's first condition refuses. |

<a id="sources-the-2026-10-10-reading-added"></a>

## Checker, protocol and scheduling references

The subject entries distinguish a formalization or correction from a recent
paper about older work. The [literature scope](proof-reuse.md#literature-scope)
includes older results selected for their relevance.

| Source | Consumer | What it would remove, or the ground |
| --- | --- | --- |
| [con-leche](proof-reuse/languages.md#con-leche-a-model-existence-proof-for-an-executable-lean-checker) | **M6.2b-0a** | Nothing. The model-existence and byte-stream refusal theorems inform review of the checker checkpoint's premises and interfaces. Lean semantics, the explicit set-theory premise and the unproved local corpus/resource bridges prevent a CIC discharge. |
| [StrandsRocq's corrected guarantees](proof-reuse/protocols.md#strandsrocq-repaired-protocol-guarantees-with-inhabited-premises) | **M6.9c** | Nothing. Jointly inhabited freshness premises and attack witnesses are useful review examples. NSL's symbolic guarantee supplies neither TLS exporter security nor the attestation/implementation connection. |
| [F13 Fair Repetitive Interval Scheduling](proof-reuse/foundations.md#f13-fair-repetitive-interval-scheduling-a-restricted-coloring-reference) | **Q5b** | Nothing. The interval-coloring result is a restricted mathematical comparator; the reduction from equal-size slots, endpoint agreement and actual placement constraints remain unproved. |
| [F14 eligible-machine interval scheduling](proof-reuse/foundations.md#f14-eligible-machine-interval-scheduling-with-an-explicit-work-bound) | **Q5b** | Nothing. Eligibility and explicit table-fit premises inform a bounded-search comparison, not a byte-placement, target-WCET or admission theorem. The existing enumeration and Q27a disposition stand. |
| [F15 HOL Light to Rocq alignment](proof-reuse/foundations.md#f15-hol-light-to-rocq-alignment-with-regeneration-required) | none · refused | The distributed translated results are axioms, so importing them fails R-05-163/R-05-164's assumption audit. Regenerated proof closure, the foundational premises, local definition alignment and reciprocal source terms remain separate qualifications. The untrusted translation method itself is not forbidden. |
| [FormalFlow's low-degree-test proof](proof-reuse/foundations.md#formalflows-low-individual-degree-test-a-statement-review-reference) | none · unread | No source license was found in the inspected snapshot, so no source adaptation is proposed. Its hidden-premise and corrected-statement examples inform the existing proof-review workflow; the quantum theorem has no selected local mathematical consumer. |

<a id="sources-the-2026-10-12-implementation-reading-added"></a>

## Compiler and machine integration sources

The consumer's own note selects a work strategy; [the architectural alternatives](../background/architectural-alternatives.md#functional-cheri-rust-compiler-starting-point)
retain displaced starting points. These are source/interface selections, not
accepted local proofs or measured porting productivity.

| Source | Consumer | What it would remove, or the ground |
| --- | --- | --- |
| [CHERIoT Rust](proof-reuse/languages.md#cheriot-rust-selected-functional-capability-aware-compiler-baseline) | none · uncelled | The selected functional baseline removes fresh capability-aware rustc/LLVM-port construction from the future certifying Rust implementation. R-18-014/R-18-015's producer is outside the priced total; RV64 target/ABI adaptation, safe-MIR correspondence, certificates and residency remain. No currently priced consumer loses an acceptance act. |
| [SYS-GARAGEDOOR](proof-reuse/systems.md#sys-garagedoor-a-composed-software-image-theorem-with-explicit-machine-entry-conditions) | **Q35d** | A concrete installation/initial-state, linking and machine-invariant recipe replaces designing that integration structure independently. Local capability entry states, canonical-term execution, contracts, loop proof, refusals and relocation still require the consumer's acts; the range stays pending a demonstrated net subtask replacement. |
| [SYS-POWER](proof-reuse/systems.md#sys-power-write-permissions-joined-to-a-crash-invariant-in-perennial) | **M5.3d** | The named write-permission/crash correspondence selects the later storage-proof interface instead of a foreign-runtime/framework port. It removes no executable persistence, codec, authentication or target-integration work from this cell. Full crash refinement and the local bit-tear/reset bridge remain separately scoped hardening duties. |
| [HW-17 Sailor](proof-reuse/hardware.md#hw-17-sailor-dependency-analysis-and-context-switch-test-generation) | **M4.4b-iii** | The selected bounded adapter can replace fresh architectural-state dependency tooling for uncovered class state. Existing generated controls and the target duty remain; adaptation of same-M-mode authority and class coverage is not measured, so the small cell receives no discount. |
| [HW-18 Granite](proof-reuse/hardware.md#hw-18-granite-hardwaresoftware-leakage-contract-composition) | none · uncelled | A reference for unpriced leakage/RTL composition, pending exact Quartz closure and local ISA/HDL correspondence. Its foreign sample theorem removes no priced local proof. |
| [HW-19 NoC-Out](proof-reuse/hardware.md#hw-19-noc-out-generated-network-proofs-reference-only) | none · unaimed | The exact artifact is unqualified and its request-dependent arbitration/output premise does not match the local fixed-schedule NoC; no local implementation consumer is selected. |
| [Archived MachCSL Rocq](proof-reuse/languages.md#archived-machcsl-a-direct-sail-monad-logic-candidate-blocked-on-source-rights) | none · unread | First-party source terms are not established. Its direct Sail-backed WP and adequacy structure remain a qualification lead rather than an adopted replacement for the required machine-logic route. |
| [AUCurves bridge reading](proof-reuse/crypto.md#aucurves-ml-kem-and-keccak-bridges-inspected-claims-do-not-supply-implementation-proofs) | none · unaimed | The inspected ML-KEM bridge concludes `True` from a trusted registry axiom and Keccak wrappers assume their own specifications; they provide no selected implementation-proof replacement. Other arithmetic results are not disposed of by this row. |

<a id="sources-the-2026-10-23-reading-added-or-requalified"></a>

## Implementation interfaces and edition boundaries

The [implementation reuse priorities](proof-reuse.md#implementation-reuse-priorities) identify useful work at existing owners. The rows claim no completed adaptation, removed acceptance clause or measured estimate reduction.

| Source | Consumer | Recommended use and remaining boundary |
| --- | --- | --- |
| [F16 native Rocq module metadata](proof-reuse/foundations.md#f16-native-rocq-module-metadata-for-the-sail-support-census) | **Q35q** | Use the locked prover's typed declarations and module traversal when scoping the missing metadata producer. Complete signature/functor provenance, concrete implementation connections and native controls remain required; rocq-lsp's opaque module serialization is insufficient. |
| [Sail V2 and ArchSem](proof-reuse/languages.md#canonical-sail-effects-existing-interpreters-and-their-tag-boundary) | **Q35p** | Read an actual effect interpreter before designing a preserving adapter. Data-associated tags, erased observations and a sequential model requiring `NoCHERI` do not implement the missing standalone tag effect or establish canonical-term agreement. |
| [Griotte](proof-reuse/hardware.md#hw-20-griotte-callreturn-and-relational-compartment-reasoning) | **M4.4** | Qualify the edition, loader-final premises and local permissions under R-15-069. The local return, fault and timer-cut observations need evidence. |
| [Kami and Kôika](proof-reuse/hardware.md) | **U-23** | Audit the example closures. Kami's selected shipped example uses `cheat : forall t, t`. Restored scripts require a separately identified build and exact audit. U-24 retains the subsequent block join. |
| [Perennial and PoWER](proof-reuse/systems.md#sys-perennial-crash-weakest-preconditions-and-recovery-reasoning) | **M5.3d**, storage refinement outside the priced total | Retain immutable Rocq crash-logic editions for the already selected write-permission/crash interface. The current Lean default branch lacks crash/recovery logic. Local storage implementation, bit-tear/reset correspondence and the complete proof remain separate work. |
| [s2n-bignum](proof-reuse/crypto.md#s2n-bignum-machine-code-arithmetic) and [libcrux](proof-reuse/crypto.md#libcrux-ml-kem-and-ml-dsa) | **M3.4b** as a low-level NTT proof-shape reference; R-05-059's crypto implementation refinement | Compare actual routine safety/event theorems and the maintained verification-status map. Foreign ISA/HOL proofs and source-level secret independence supply no emitted CHERI-binary constant-time theorem. |
| [fullVerif](proof-reuse/crypto.md#fullverif-execution-aware-composition-of-masked-hardware) | the post-M10 probing-model work; masked-datapath construction outside the priced total | Compare execution-aware gadget-composition premises and actual source terms. PINI under the stated probe/control assumptions does not establish fault detection, power/EM security or the local masking theorem. No GPL checker import or additional implementation is selected. |
| [Corrected WasmCert](proof-reuse/parsers.md#wasmcert-coq-type-safety-and-interpreter-refinement-with-concrete-boundaries) | **Q34g** | Qualify the source with repaired copied-prefix and update-fit assumptions, also already selected for the separate CertiRocq compatibility trial. Concrete arrays, remaining external operations, full Core 3.0, parser/host correspondence and native refinement remain owed. |
| [vasn](proof-reuse/parsers.md#vasn-licensed-per-proof-and-differential-oracle-candidate) | none · uncelled: R-18-029's ASN.1-to-Narcissus front end | Compare licensed UPER/APER fragmentation, alignment and version-dependent injectivity with the required Narcissus descriptor. Verus/helper trust, schema fidelity, complete source terms and bounded target refinement prevent a direct shipped import. |

## Proof production and replay

| Source | Consumer | Work the method can replace and what remains |
| --- | --- | --- |
| [Ship your interpreter](proof-reuse/languages.md#instruction-rules-and-reflective-replay) | none · unread | No source grant established. The public rule-per-class design informs Q35k. All canonical decoding and step proofs remain local. |
| [Theorem Labs' reflective executor](proof-reuse/languages.md#instruction-rules-and-reflective-replay) | **Q35d** | Replace repetitive block tactics with a checked plan where it reaches every required exit. Prove local summaries, progress and observation coverage. |
| [Rocq Bottom](proof-reuse/rocq-trials.md#rocq-bottom-and-unsigned-addition) | none · uncelled | Propose interval bounds for R-05-145 and R-05-146 in the CHERI-TAL soundness work. Runtime range proofs and correspondence to the machine width remain local. |
| [rocq-partial](proof-reuse/rocq-trials.md#rocq-partial-and-recursive-inference) | **M6.2b-0a** | Compare the graph induction rule on a terminating recursive check. The example leaves cumulative work, exhaustion and the loaded extensionality axiom to resolve. |
| [Rocq4All](proof-reuse/languages.md#checker-and-conversion-candidates) | **M6.2b-0a** | Compare the export theorem's environment decomposition. Local byte correspondence, guard support and the instantiated metatheory remain open. |
| [VMC](proof-reuse/languages.md#checker-and-conversion-candidates) | **M6.2b-0b-ii** | Separate execution from positive conversion soundness. The model assumptions, local judgment and bounded refusal cases remain open. |
| [Keel](proof-reuse/languages.md#bounded-checker-costs) | **M6.2b-0b-iii** | Compare prepayment of variable work against nested budget resets. The resource model and PCUIC proofs remain local. |
| [CertiRocq's Clight pipeline](proof-reuse/languages.md#certirocq-verified-gallina-compiler-components) | **M6.2b-ii** | Start from the result-layout relation. Discharge the GC-free representation and all failure cases on the qualified checker. |
| [Sumatra](proof-reuse/languages.md#resource-splitting) | none · uncelled | R-18-018's CHERI-TAL soundness work can reuse split laws after removing extensionality and adding erasure and control-flow rules. |
| [Charon](proof-reuse/languages.md#mir-extraction-and-c-lowering) | none · uncelled | Compare an existing MIR export with the certifying Rust producer's source and layout requirements before writing an extractor. |
| [Eurydice](proof-reuse/languages.md#mir-extraction-and-c-lowering) | none · uncelled | Compare a typed C lowering on the same Rust case. Preservation through panic paths and the local backend remains open. |
| [Almide](proof-reuse/parsers.md#guest-object-evidence) | **Q50c** | Reuse the separation of emitted witnesses and independently decoded accesses. Prove completeness and byte correspondence. |
| [Iris-RichWasm](proof-reuse/parsers.md#guest-object-evidence) | **Q50c** | Adapt the linking example to import ownership. Full Core, host effects and the assumption audit remain. |
| [SEC-ic3-sim](proof-reuse/hardware.md#sequential-equivalence-witnesses) | **Q50k** | Trial a witness producer on the authority circuit. Prove circuit encoding and reset correspondence before relying on its output. |
| [Certifaiger](proof-reuse/hardware.md#sequential-equivalence-witnesses) | **Q50k** | Reuse the simulation and induction obligations. The local kernel must check their proofs and composition. |

## What no cell prices, and where the map books it

Every `uncelled` row above points at an obligation the register owes and no cell prices, and [the proof map's mandatory work](unassigned-proof-map.md#8-mandatory-work-outside-the-priced-total) books each one: the HAL's implementation in certifying Rust, which the VerusBelt and RustHornBelt rows reach through R-18-018's manual-proof path; R-18-014's certifying Rust compiler, which the RustCompCert, Lean-MLIR and Tree Borrows rows reach; the full Iris refinement proofs for the kernel and the storage stack, which the Quiver row reaches; and CHERI-TAL soundness, R-18-018's second sub-deliverable, which that section books as carrying no cell and which is where R-05-119 and R-05-121 trace, those two stating the definite-initialization attribute the RustHornBelt row names beside the manual-proof path. That section names neither of those two ids, and no cell and no slice names them either, so what places them is their own trace line. What this record does add is that the sweep's strongest language sources point at obligations no cell prices: a source aimed at one is a reading, and pricing a cell because a source now exists for it would be the survey opening a cell, which the plan refuses.

## What this record does not decide

It does not decide that a named consumer should take its source. A cell states what it reuses in its own reuse note; what is settled here is which source resolves to which consumer, and on what ground a source resolves to none.

It does not price anything, propose a range, or move one. The consumer rows identify existing start-froms, method and measurement references, or restricted comparisons. None claims a removed proof obligation on which to base a re-price.

It does not fix a `none` row forever. A register act or a new cell can give an uncelled obligation an owner, an unread licence can be read at the milestone that would incorporate it, and a refused import stays refused only while the entry that refuses it stands. A row changes when its ground does, and not before.

It performs no licence reading of its own and pins, builds or vendors nothing. The terms it repeats are bound to the source editions and license instruments in the subject records.
