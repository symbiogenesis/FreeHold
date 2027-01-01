# Hardware, ISA, capability and interconnect proof reuse

This inventory records upstream proof subjects and their fit to FreeHold.
Entries identify the inspected editions and terms. A published mechanization
supplies evidence about its stated machine, parameters and assumptions. The local
qualification at each entry states the correspondence and validation needed to
transfer that evidence. Sources are recorded as references for those trials.

The selection favors published, inspectable mechanizations and established
project proof suites. Entries explicitly marked partial are useful research
leads, not gold-standard completed proofs. Version information describes the
inspected upstream environment, not a compatibility result with this project's
installed Rocq. License dispositions follow the current [third-party
policy](../../../THIRD-PARTY.md); permissive terms alone do not make a proof usable.
Every entry naming a Sail revision also inherits that tool's own terms and trust
boundary. [Sail](https://github.com/rems-project/sail) is BSD-2-Clause on its
`sail2` default branch, with the ASL-derived `aarch64` model and the files its
`THIRD_PARTY_FILES.md` names carved out, so a vendored Sail tree is not uniformly
two-clause and a `master` path does not resolve. Its type checker and its
prover-definition backends are unverified OCaml, inside the trusted base of every
proof stated over the definitions they emit; Sail is the infrastructure those
proofs are built on and proves nothing itself.

## Local obligations, including completed work

The [register](../../requirements-register.md), [crown jewels](../crown-jewels.md)
and [project plan](../../../PLAN.md) own the current
obligations and status. The following mapping is a research index, not a second
completion ledger.

| Local subject | Existing artifact and remaining connection | Candidate entries |
| --- | --- | --- |
| Capability encoding, R-15-007a/R-15-007b; M0.6f | The model and helper-property suite exist, but the frozen-width representation theorem, including the malformed set, remains open. | HW-01, HW-02, HW-03, HW-04 |
| Capability safety and adversarial code, R-13-016/R-13-017, CJ-CERISE | The canonical Sail connection, universal contract and concrete memory laws remain the foundation work identified in the [foundation map](../../hardware/cheri-foundation-map.md). | HW-03, HW-04, HW-05, HW-06, HW-20 |
| Functional RTL refinement, R-01-003/R-05-019b/R-05-158, CJ-RTL-SAIL | RTL elaboration and the R1/R2 bring-up and comparison work do not establish the closing unbounded theorem. | HW-07, HW-08, HW-09, HW-10, HW-11, HW-12, HW-16 |
| ECC, tag integrity and atomic commit, R-15-175 through R-15-181a | Modeled memory behavior and bring-up exist; the concrete SECDED/DECTED implementation, fault model, fixed latency and RTL connection remain distinct obligations. | HW-13, HW-14 |
| NoC and bank isolation, R-15-211/R-15-222a/R-15-223/R-15-228, CJ-ISOL | The isolation model is unauthored. M0.14's latency classes and M0.16's sequencer do not supply it. [PartitionContext.v](../../../proofs/PartitionContext.v) reasons about context state, not arbitrary NoC executions. | HW-09, HW-15, HW-19; the negative findings below |
| Broad partition-state restoration, R-07-015/R-07-014c; M4.4b-ii/b-iii | The bounded scalar composition and final-restore controls exist. General CSR/pending and V/M state still need their profile-owned rosters and target joins; automation may replace a fresh dependency analyzer, never the total-restore obligation. | HW-17 |
| Architectural leakage versus cycle observations, R-05-004/R-05-019b, CJ-RTL-SAIL | On-artifact CT and the closing hardware refinement remain hardening work. Leakage-contract composition is a separate donor opportunity from numeric WCET and analog probing security. | HW-18 |
| Attestation and hardware/software boundary, R-05-082/R-05-160, CJ-HAL | [RotFirmware.v](../../../proofs/RotFirmware.v), [RomVerifier.v](../../../proofs/RomVerifier.v) and other statement artifacts do not supply peripheral RTL refinement or a physical sensor theorem. | HW-06, HW-09 |

## Capability and ISA proofs

### HW-01: Sail CHERI-RISC-V compressed-capability helper properties

**Standing: established, already partly reused here.** The CTSRD-CHERI
[artifact](https://github.com/CTSRD-CHERI/sail-cheri-riscv-verif/tree/4da8fd10)
provides SMT-checkable helper properties in
[cap_properties.sail](https://github.com/CTSRD-CHERI/sail-cheri-riscv-verif/blob/4da8fd10/cap_properties.sail).
The [README](https://github.com/CTSRD-CHERI/sail-cheri-riscv-verif/blob/4da8fd10/README.md)
distinguishes those results from whole-ISA proofs still under development and
records Sail `63343363` with ISA `929cf11`; it supports Sail SMT and Isla checks.
Authorship and funding notices are in its
[BSD-2-Clause LICENSE](https://github.com/CTSRD-CHERI/sail-cheri-riscv-verif/blob/4da8fd10/LICENSE),
already retained locally as [LICENCE.cheri-verif](../../../model/LICENCE.cheri-verif).

**Reuse:** preserve the existing
[transcription](../../../model/model/unit_tests/cap_properties.sail), whose exact
widths and toolchain differ from upstream. This is the nearest source-language
precedent for R-15-007a. A helper SMT result does not establish the requested
round-trip and malformed-set characterization for the local bounds encoding.
Importing the upstream file again supplies no missing theorem. Further reuse
requires a property-by-property comparison against the local Sail definitions.

### HW-02: CHERIoT Sail encoding and monotonicity properties

**Standing: inspectable Sail property suite.** The paper-cited edition
`43dead94f190f87b1bb18a7fe46add98ec97803c` contains
[properties/props.sail](https://github.com/CHERIoT-Platform/cheriot-sail/blob/43dead94f190f87b1bb18a7fe46add98ec97803c/properties/props.sail),
including `prop_decEnc`, `prop_andperms`, `prop_setbounds` and
`prop_setbounds_monotonic`. It is an independent source of representation
questions worth asking of R-15-007a. The
[LICENSE](https://github.com/CHERIoT-Platform/cheriot-sail/blob/43dead94f190f87b1bb18a7fe46add98ec97803c/LICENSE)
is BSD-2-Clause outside the explicitly separate prover snapshots, naming
Microsoft and the CHERI Sail contributors. Retain that full notice for any
adaptation. A compatible Sail/compiler/solver combination is not replayed here.

**Reuse:** adapt statements after semantic review. CHERIoT's address, exponent,
mantissas, permission compression and roots differ from this profile. Moreover,
the source comments out the `$property` marker on `prop_base_lteq_top`; the
presence of a function must not be reported as a proved universal property.
This matters directly to the local malformed-encoding obligation. No direct
import is justified by the shared word "CHERI".

### HW-03: CHERI-MIPS capability monotonicity

**Standing: published architecture-scale mechanization in Isabelle.** Thomas
Bauereiss developed the capability proof; Kyndylan Nienhuis developed the
`Word_Extra` library, with Bauereiss contributions. The
[artifact at 38d00591864abe3bd03d1fcd9efcb0a77921593a](https://github.com/CTSRD-CHERI/sail-cheri-mips-proofs/tree/38d00591864abe3bd03d1fcd9efcb0a77921593a)
separates abstract monotonicity in `proof/Properties.thy` from instruction-local
obligations and the architecture instance in
[CHERI_MIPS_Properties.thy](https://github.com/CTSRD-CHERI/sail-cheri-mips-proofs/blob/38d00591864abe3bd03d1fcd9efcb0a77921593a/proof/CHERI_MIPS_Properties.thy).
It records Isabelle 2019, Sail `63343363`, Lem `a839114` and ISA `4d8457c1`.
The [LICENCE](https://github.com/CTSRD-CHERI/sail-cheri-mips-proofs/blob/38d00591864abe3bd03d1fcd9efcb0a77921593a/LICENCE)
is BSD-2-Clause for the proof, with dependency-specific licenses in `lib/` and
`sail-cheri-mips/`.

**Reuse:** use the abstract/local decomposition as a rigorous reference for
R-13-016 and the profile's capability safety. The proof is for CHERI-MIPS and
its exact semantics; the local Sail-emitted Rocq term is a different subject.
Transport requires an explicit relation and newly discharged instruction
obligations. Its generated lemmas were subsequently edited by hand; blindly
rerunning the old generator is specifically discouraged upstream.

### HW-04: Morello reachable-capability monotonicity

**Standing: peer-reviewed architecture-scale proof.** Thomas Bauereiss, Brian
Campbell, Thomas Sewell, Alasdair Armstrong, Lawrence Esswood, Ian Stark, Graeme
Barnes, Robert N. M. Watson and Peter Sewell, *Verified Security for the Morello
Capability-enhanced Prototype Arm Architecture*, ESOP 2022. The
[source](https://github.com/CTSRD-CHERI/sail-morello-proofs/tree/7ef5abd132998f9d9969b6d23b6c7d57f01c5275)
contains `morello_monotonicity` in
[CHERI_Monotonicity.thy](https://github.com/CTSRD-CHERI/sail-morello-proofs/blob/7ef5abd132998f9d9969b6d23b6c7d57f01c5275/CHERI_Monotonicity.thy).
Dependencies include Isabelle 2020, compatible AFP `Word_Lib`, Sail `5d18bd95`,
the Morello model and the CHERI abstraction. Generated lemmas are checked by
Isabelle. The [LICENCE](https://github.com/CTSRD-CHERI/sail-morello-proofs/blob/7ef5abd132998f9d9969b6d23b6c7d57f01c5275/LICENCE)
is BSD-2-Clause, copyright Bauereiss and Sewell.

**Reuse:** strong exemplar for R-13-016 and R-15-007a's architecture-level
context, especially instruction, memory-access and fetch proof decomposition.
It proves a Morello security property, not this bounds representation or RTL.
The foreign logic, architecture-specific invariant and canonical-Sail bridge
make this a substantial adaptation. The smaller Sail helper properties beside
the Isabelle proof are potential statement-level inputs, not local witnesses.

### HW-05: Cerise universal contract and sentry encapsulation

**Standing: published Rocq/Iris mechanization and existing project pin.** Aïna
Linn Georges, Armaël Guéneau, Thomas Van Strydonck, Amin Timany, Alix Trieu,
Dominique Devriese and Lars Birkedal, [*Cerise: Program Verification on a
Capability Machine in the Presence of Untrusted Code*](https://cs.au.dk/~timany/publications/pub_pages/2023-cerise-jacm/).
At `9eb72e675216d7c5473499f392b18049364db03a`,
[theories/fundamental.v](https://github.com/logsem/cerise/blob/9eb72e675216d7c5473499f392b18049364db03a/theories/fundamental.v)
and the adequacy examples provide the universal-contract machinery. The
`opam` file selects Coq 8.20.0, Iris 4.3.0 and stdpp 1.11.0, plus
`machine_utils`. Its [LICENSE](https://github.com/logsem/cerise/blob/9eb72e675216d7c5473499f392b18049364db03a/LICENSE)
is BSD-3-Clause except `extra/`, whose separate terms must remain separate.

**Reuse:** this is the principal same-language precedent for CJ-CERISE and
R-13-016. It supplies reasoning about arbitrary unknown code and sentries on
its abstract capability machine. Uncompressed abstract capabilities, encoding
parameters, memory semantics and its instruction set are not the frozen Sail
term. The [foundation map](../../hardware/cheri-foundation-map.md) correctly retains that
missing connection. Importing only the fundamental theorem would import its
subject and premises, not eliminate them.

### HW-06: Cerisier attestation and modeled trusted sensor

**Standing: Rocq/Iris artifact for the published
[Cerisier paper](https://arxiv.org/abs/2604.13638), extending Cerise.** Authors:
June Rousseau, Denis Carnier, Thomas Van Strydonck, Steven Keuchel, Dominique
Devriese and Lars Birkedal. It is a PLDI 2026 publication, Proc. ACM Program.
Lang. 10, PLDI, [doi 10.1145/3808287](https://doi.org/10.1145/3808287); the arXiv
posting is its open copy and not a result awaiting review. The
edition `57ed584ae17eed308ae0fa554cf0dde9843112c1` provides
`cerisier_universal_contract` in
[theories/logrel/fundamental.v](https://github.com/logsem/cerisier/blob/57ed584ae17eed308ae0fa554cf0dde9843112c1/theories/logrel/fundamental.v),
plus mutual-attestation, secure outsourced computation and trusted-memory
readout adequacy proofs. Its README records Coq 8.18.0, stdpp 1.9.0 and Iris
4.1.0. The [LICENSE](https://github.com/logsem/cerisier/blob/57ed584ae17eed308ae0fa554cf0dde9843112c1/LICENSE)
is BSD-3-Clause outside `extra/`. Attribute the paper and Cerisier contributors
as well as preserving the source notices in any later incorporation.

**Reuse:** directly relevant to R-13-016 and R-05-160's attestation/capability
seam, but not to physical sensor fidelity. Its explicit assumption audit is
particularly valuable: instruction/permission encoding laws, idealized
injective hash functions, additional hash algebra for mutual attestation and
functional extensionality in case studies. These do not silently become
theorems about SHA-256, collision resistance or the project's RoT. Reuse needs
the canonical machine bridge and a cryptographic interpretation of the hash
assumptions. The [README](https://github.com/logsem/cerisier/blob/57ed584ae17eed308ae0fa554cf0dde9843112c1/README.md)
documents `make assumptions`; no local replay is claimed.

## Hardware refinement and reusable circuit proofs

### HW-07: Kami modular refinement and pipeline/FIFO examples

**Standing: peer-reviewed Coq hardware framework.** Joonwon Choi, Muralidaran
Vijayaraghavan, Benjamin Sherman, Adam Chlipala and Arvind,
[*Kami*, ICFP 2017](https://adam.chlipala.net/papers/KamiICFP17/).
The MIT edition `3f9c603aaff3ea35ca6deb880a49ac2a9e62738b` includes
`fetchDecode_refines_fetchNDecode` and cache/fetch refinements in
[Kami/Ex/ProcFDCorrect.v](https://github.com/mit-plv/kami/blob/3f9c603aaff3ea35ca6deb880a49ac2a9e62738b/Kami/Ex/ProcFDCorrect.v),
plus `FifoCorrect.v`, `SimpleFifoCorrect.v` and `RefinementFacts.v`.
The README specifies Coq 8.12.x and separately describes Bluespec extraction.
The actual [LICENSE](https://github.com/mit-plv/kami/blob/3f9c603aaff3ea35ca6deb880a49ac2a9e62738b/LICENSE)
is MIT, copyright 2017 CSAIL, Massachusetts Institute of Technology.

**Source caveat checked 2026-10-23:** at this exact edition, the body of
`fetchDecode_refines_fetchNDecode` is commented behind `SKIP_PROOF_ON`; its
active proof is `apply cheat`. In
[CommonTactics.v](https://github.com/mit-plv/kami/blob/3f9c603aaff3ea35ca6deb880a49ac2a9e62738b/Kami/Lib/CommonTactics.v),
`cheat` is declared as `Axiom cheat: forall t, t`, which can instantiate `False`.
Thus the theorem as distributed directly uses an inconsistent proof shortcut;
its `Qed` is not an acceptable empty-assumption witness. The upstream
[skip_proof.sh](https://github.com/mit-plv/kami/blob/3f9c603aaff3ea35ca6deb880a49ac2a9e62738b/skip_proof.sh)
with `-r` exposes the retained proof scripts and removes those example shortcuts.
That transformation and a successful full-proof build are not replayed here.
U-23 must distinguish the shipped theorem's assumption report from a separately
identified restored-proof build and audit the latter's transitive closure.
The script only changes `Kami/Ex/*.v`; it leaves the global `cheat` declaration
in `CommonTactics.v`, which this example imports. The local gate rejects an
undeclared axiom anywhere in the loaded environment, even if a restored theorem
no longer depends on it. Qualification therefore also needs an identified patch
removing that declaration, a rebuild that refuses remaining uses, and an audit
of the complete loaded environment. This finding does not assert that every
Kami library lemma depends on `cheat`.

**Reuse:** permissible framework and proof-script reference for the closing CJ-RTL-SAIL route
and reusable buffer/refinement lemmas. The example processor is not CVA6-CHERI,
and a theorem over Kami semantics does not cover Verilog emission, synthesis,
the local ISA, timing or noninterference automatically. Select an actual block,
instantiate its preconditions and connect its observations to the canonical
Sail model before import. The separately maintained SiFive rewrite is not the
same library edition and should not be mixed into this dependency closure.

### HW-08: Kôika verified rule-to-circuit compiler

**Standing: kernel-checkable Coq compiler theorem.** Clément Pit-Claudel and
Thomas Bourgeat are the package authors. At
`8921e30434d9e351c49df84c9aa14e72b0456ad0`,
[`compiler_correct`](https://github.com/mit-plv/koika/blob/8921e30434d9e351c49df84c9aa14e72b0456ad0/coq/CompilerCorrectness/Correctness.v)
relates interpretation of a typed scheduled rule cycle to the compiled
register-output circuits. The statement exposes the external-function
interpretation and correctness-typed local optimizer; these are real inputs.
`koika.opam` requires Coq at least 8.18 or its stated Ltac2 alternative.
The [LICENSE](https://github.com/mit-plv/koika/blob/8921e30434d9e351c49df84c9aa14e72b0456ad0/LICENSE)
contains LGPL 2.1 text; it does not settle the only/or-later election, as the
existing third-party reading already records.

**Reuse:** excellent comparator for CJ-RTL-SAIL's compiler leg and scheduled
hardware semantics. It does not prove imported SystemVerilog correct or prove
an ISA refinement for an arbitrary generated circuit. The current tracked-tree
license policy and unsolved semantic joins rule out a direct import. Retain
as a reference and compare against Kami at the closing-route decision.

### HW-09: Silver Oak AES, FIFO and hardware/software proofs

**Standing: Coq proof-of-concept with concrete component theorems.** The Project
Oak authors' [PLARCH 2023 presentation](https://pldi23.sigplan.org/details/plarch-2023-papers/23/Silver-Oak-Hardware-Software-Co-Design-and-Co-Verification-in-Coq)
describes Cava AES and Bedrock2 driver co-verification. At
`cccfdb4e19c5906256d2ed4487bf1a0aa2fab99e`,
[AES256Equivalence.v](https://github.com/project-oak/silveroak/blob/cccfdb4e19c5906256d2ed4487bf1a0aa2fab99e/silveroak-opentitan/aes/Impl/AES256Equivalence.v)
contains `full_cipher_equiv` and `full_cipher_inverse`;
[FifoProperties.v](https://github.com/project-oak/silveroak/blob/cccfdb4e19c5906256d2ed4487bf1a0aa2fab99e/cava2/Components/FifoProperties.v)
contains `fifo_invariant_preserved`, `fifo_output_correct`,
`fifo_invariant_at_reset` and `fifo_correctness`. The root README specifies Coq
8.13.0. [LICENSE](https://github.com/project-oak/silveroak/blob/cccfdb4e19c5906256d2ed4487bf1a0aa2fab99e/LICENSE)
and those source headers state Apache-2.0, copyright Project Oak Authors.

**Reuse:** high-value permissible examples for CJ-HAL, CJ-RTL-SAIL and
R-05-059's functional layer. FIFO capacity assumes more than one entry and a
specific handshake specification. The project explicitly does not verify the
Cava-to-SystemVerilog infrastructure. Neither AES functional correctness nor
FIFO correctness proves masking, glitch resistance, the local AES-GCM
representation, or the NoC's timing noninterference. These are adapters and
proof patterns, not interchangeable local theorem constants.

### HW-10: CHERIoT-Ibex observational RTL/Sail verification

**Standing: substantial published verification, with an artifact qualification
gap.** Louis-Emile Ploix, Alasdair Armstrong, Tom Melham, Ray Lin, Haolong Wang
and Anastasia Courtney, [*Comprehensive Formal Verification of Observational
Correctness for the CHERIoT-Ibex Processor*](https://arxiv.org/abs/2502.04738),
2025. The paper describes unbounded SVA proof using Jasper, memory-trace
equivalence, a compressed-capability data-type invariant and bounded-response
premises for liveness. At the project's pin
`cc4b8873530360e3b883300a659b7c0353e36c5b`,
[dv/formal/README.md](https://github.com/microsoft/cheriot-ibex/blob/cc4b8873530360e3b883300a659b7c0353e36c5b/dv/formal/README.md)
instead says there is currently no liveness and exposes `prove_no_liveness`.
It excludes stack zeroing and reservation/revocation. The [source census](../../implementation/evidence/upstream-source-refresh-20261213.json)
records the unchanged formal README and the RTL changes for compressed HINTs and
tag-shadow bounds. The paper’s full result still requires a formal replay.

The standalone [lowRISC Ibex reference](https://github.com/lowRISC/ibex/blob/35c95d7a1324bcb6cd0a89c4276949301e8b4823/doc/03_reference/cheriot.rst)
extends CHERIoT with resumable NMIs. It saves PCC in `mnepcc`, enters via
`mntcc` and provides `mnscratchc` for handler state. The Microsoft proof
artifact does not cover this implementation. FreeHold excludes a second
saved-PC bank under R-15-073b. OpenTitan also selects its own Ibex revision
through its [vendor lock](https://github.com/lowRISC/opentitan/blob/f4d1126f154d5c4b8a10104a1f4a5a7a7fc663a3/hw/vendor/lowrisc_ibex.lock.hjson).

**Reuse:** the closest concrete CHERI RTL-to-Sail methodology for R1/R2 and
CJ-RTL-SAIL. It needs the lowRISC Sail fork, `psgen`, Nix and JasperGold, with
reset and clock-gating configuration changes. The
[Apache-2.0 LICENSE](https://github.com/microsoft/cheriot-ibex/blob/cc4b8873530360e3b883300a659b7c0353e36c5b/LICENSE)
permits source reuse with its notices. RV32 CHERIoT, its modified specification,
microarchitecture-specific invariants and unchecked Sail-to-SV translation
do not discharge the frozen RV64 CVA6 theorem or its Rocq proof endpoint.

### HW-11: VeriCHERI security properties and representability invariant

**Standing: published method with a partial public artifact.** Anna Lena Duque
Antón, Johannes Müller, Philipp Schmitz, Tobias Jauch, Alex Wezel, Lucas
Deutschmann, Mohammad Rahmani Fadiheh, Dominik Stoffel and Wolfgang Kunz,
[*VeriCHERI: Exhaustive Formal Security Verification of CHERI at the
RTL*](https://arxiv.org/abs/2407.18679), ICCAD 2024. The
[author repository](https://github.com/RPTU-EIS/VeriCHERI) describes monotonicity
functions and a representability-invariant property sketch under
`CHERIoT-invariants/`. That is narrower than a turnkey release of the paper's
entire verification environment. The inspected public README and root listing
do not supply a reuse grant or replay environment. A full package/file-header
license audit remains required; absence of a root license alone is not a
conclusion about every file's terms.

**Reuse:** reference for security-property decomposition, R-15-007a and
CJ-RTL-SAIL's hyperproperty half. No code is copied. The paper's CHERIoT RTL
subject and its assumptions must be distinguished from the functional
observational equivalence in HW-10 and from FreeHold noninterference.
This entry is a qualified lead, not a claim that an importable completed proof
was located. The dated branch reading has no immutable artifact pin here.

### HW-12: RISC-V Formal instruction and interface checks

**Standing: established solver-based verification framework.** Claire Xenia
Wolf and contributors. At `c992aa61fdfe0846c5ed90324c596202a1c69b76`,
[checks/rvfi_insn_check.sv](https://github.com/YosysHQ/riscv-formal/blob/c992aa61fdfe0846c5ed90324c596202a1c69b76/checks/rvfi_insn_check.sv)
connects RVFI retirement observations with generated instruction specifications,
including [insns/insn_add.v](https://github.com/YosysHQ/riscv-formal/blob/c992aa61fdfe0846c5ed90324c596202a1c69b76/insns/insn_add.v).
[COPYING](https://github.com/YosysHQ/riscv-formal/blob/c992aa61fdfe0846c5ed90324c596202a1c69b76/COPYING)
and the check's own header grant ISC-style permissive terms, copyright 2017
Wolf. The applicable Yosys/SymbiYosys/solver versions and proof depth are
configuration-specific and not replayed here.

**Reuse:** appropriate for R2's BMC smoke and retirement-interface obligations.
At this revision the generated signed division and remainder models divide
unsigned outside the alternative-operations mode (F-470) and no `czero` model
exists, so the smoke's plan owes models in their place. Local RVFI-DII testing
already has its own protocol provenance. Plain RVFI integer register/memory
fields do not describe tags, local permissions, revocation or the canonical Sail
semantics. A passing instruction check is not an unbounded complete processor
theorem; extending the interface and proving state continuity remain work. Do
not duplicate the existing harness merely to record this reference.

## ECC and interconnect

### Research handoff for future code and decoder proofs

The [coding survey](../../background/open-math-conjectures.md#optimal-binary-code-rate-versus-distance) informs the concrete ECC obligations below and Q23g's still-unselected link code. These are evaluation leads under the existing contracts, not new code selections. The 2026 improvements to asymptotic binary rate-distance upper bounds constrain possible designs; they supply neither a construction nor a short-block decoder. The survey records an inspected Lean theorem for a strict improvement below the second MRRW rate, with the same bound as Alrabiah-Guruswami's channel argument. Salmon's October preprint reports the asymptotic Delsarte bound for every relative distance strictly between zero and one half. Attaining the relaxed optimum with actual codes is a separate question. Reusing the Lean theorem would require replay and an imported-assumption audit, then a separate derivation of any claimed finite-length constraint; an asymptotic limsup theorem alone supplies no bound for a selected short block. A proposed memory-code proof still needs the actual generator/parity relation, distance and correction/detection claims at the selected widths, then the RTL, atomic data/tag and fixed-latency joins. Representative acceptance witnesses exercise a correctable pattern, a required detected pattern and an out-of-model pattern without claiming the latter is covered. The physical fault distribution remains a separate input.

The [Reed-Solomon survey](../../background/open-math-conjectures.md#deterministic-fully-polynomial-list-decoding) distinguishes folded codes from ordinary RS and two regimes for ordinary RS. With arbitrary evaluation points the September capacity decoder needs characteristic `p > k-1` for dimension `k >= 2`. A binary extension field at `k = 3` fails that test. With specially constructed evaluation points, Alrabiah, Goyal and Guruswami also cover characteristic two. Verify the points and extension degree before applying that result. Budget construction separately from decoding.

Both approaches quote polynomial costs at fixed gap from capacity. The shrinking-gap barriers concern particular families. At gap `3/n` some subgroups give exponentially large lists. At gap `floor(n^alpha)/n` the threshold decision is NP-complete over evaluation sets and fields produced by the reduction. A fixed gap alone cannot ensure a short list on an arbitrary binary domain either. For a restricted family, check its own list-size guarantee at the selected gap. A finite recovery proof must fix the field representation, evaluation points, length, rate, radius and list cap, prove list completeness and bound the cost of authenticated selection. A received word with two valid candidates tests whether the decoder incorrectly assumes uniqueness.

The [small-workspace decoder](../../background/open-math-conjectures.md#capacity-approaching-decoding-with-small-workspace) offers a separate scratch-space comparison for its supported lengths and fixed parameters. Its `N^tau` workspace excludes read-only random-access input and sequential output. Charge those stores, code representation, candidate buffering or repeated authentication, and the `N^(1+tau)` work when building a target bound. A useful resource witness separates scratch from total resident bytes and exercises the maximum admitted candidate count. It provides no streaming-input theorem or fixed-latency hardware decoder. In particular, none of these list-decoding leads satisfies the [current endpoint selection predicate](../../hardware/ensemble-link-contract.md#21-the-selection-predicate) merely by reaching capacity; its admitted families and decoded-bits-only interface still govern Q23g.

The [VT construction](../../background/open-math-conjectures.md#finite-length-optimality-of-single-deletion-vt-codes) is retained for a future synchronization-loss channel, not the current substitution/erasure obligations. The June 2026 TMLR publication proves that the LLM-derived rule generates the VT family; it still leaves finite-length maximality open beyond the established small lengths. Before using it, select a deletion model and prove the finite encode/decode relation; exercise deletion at the first and last positions and distinguish two-deletion or substitution inputs from the theorem's domain. No matching physical channel is presently supplied.

The [seven-cycle construction and checker](../../background/open-math-conjectures.md#shannon-capacity-of-the-seven-cycle) likewise await an actual `C_7` confusability model. A proof experiment would first verify base-certificate independence and cardinality and then the recursive arithmetic; the surveyed package's default supplied counts are not a substitute for its `--recomputed` path. Refusing a deliberately confusable pair or corrupted count distinguishes a certificate check from trusting the reported bound. Tandon's heterogeneous recursion has no Lean proof in the surveyed package. The December X002 proof reports a stronger bound from a different construction. Checking its root enclosure leaves independence and cardinality to the certificate and proof. Even successful replay would supply a lower bound in that graph model, not its exact capacity, a platform channel model, authentication or an admitted decoder.

### HW-13: Infotheo Hamming and linear error-correcting-code proofs

**Standing: published Rocq/MathComp library.** Initial authors Reynald Affeldt,
Manabu Hagiwara and Jonas Senizergues, with the contributors credited in the
[repository](https://github.com/affeldt-aist/infotheo). At
`de3a127c5fcb4a5d121225e22003936098c4136a`,
[ecc_classic/hamming_code.v](https://github.com/affeldt-aist/infotheo/blob/de3a127c5fcb4a5d121225e22003936098c4136a/ecc_classic/hamming_code.v)
proves `hamming_min_dist`, `hamming_repair_img` and `hamming_MD_decoding`;
`linearcode.v` and `reed_solomon.v` provide broader coding algebra. The current
package requires MathComp at least 2.4.0 and analysis at least 1.12.0 among its
dependencies. Its [LICENSE](https://github.com/affeldt-aist/infotheo/blob/de3a127c5fcb4a5d121225e22003936098c4136a/LICENSE)
contains LGPL 2.1; both source and
[opam](https://github.com/affeldt-aist/infotheo/blob/de3a127c5fcb4a5d121225e22003936098c4136a/rocq-infotheo.opam)
explicitly elect **LGPL-2.1-or-later**.

**Reuse:** gold-standard same-language mathematical reference for
R-15-175/R-15-178a/R-15-181a. A distance-three Hamming theorem is not the
project's extended SECDED implementation or its separate DECTED tag code.
Physical interleaving, error-distribution assumptions, atomic data/tag writes
and fixed latency lie outside these statements. The current policy against
reciprocal tracked source prevents direct copying; the mathematical argument
and possible separately contained library use need an explicit future choice.

### HW-14: OpenTitan SECDED formal assertions and generator

**Standing: established hardware project proof suite.** The lowRISC
contributors' [SECDED generator documentation](https://opentitan.org/book/util/design/index.html)
describes generated RTL, assertions and formal targets. At local upstream pin
`f4d1126f`,
[prim_secded_39_32_assert_fpv.sv](https://github.com/lowRISC/opentitan/blob/f4d1126f154d5c4b8a10104a1f4a5a7a7fc663a3/hw/ip/prim/fpv/vip/prim_secded_39_32_assert_fpv.sv)
contains `SingleErrorCorrect_A`, single/double detection and syndrome properties,
under `MaxTwoErrors_M`, which assumes at most two injected errors.
[util/design/secded_gen.py](https://github.com/lowRISC/opentitan/blob/f4d1126f154d5c4b8a10104a1f4a5a7a7fc663a3/util/design/secded_gen.py)
generates the assertion family. The [source comparison](../../implementation/evidence/upstream-source-refresh-20261230.json)
records byte-identical 39/32 assertion and generator sources. The generator
supports data widths through 256 bits with an iterative selection algorithm for larger
Hsiao codes, rewrites the emitted encoders, and computes software parity with integers,
applying inverted-code masks after parity generation. Any selected output still
requires qualification. Both file headers name Apache-2.0 and lowRISC
contributors, under the root
[LICENSE](https://github.com/lowRISC/opentitan/blob/f4d1126f154d5c4b8a10104a1f4a5a7a7fc663a3/LICENSE).

**Reuse:** nearest permissible verification-IP template for the data-code half
of R-15-175/R-15-179/R-15-181a. The inspected instance is 39/32, not the local
266/256 codeword or the independent validity-tag DECTED plane. Instantiate and
reprove the intended generator output, preserve the fault assumptions, and
connect error status to local fail-stop behavior. This source inspection does
not establish any target's solver success, nor fixed latency, in-transit
coverage or atomic memory commit. Use the existing gitlink when that RTL is
implemented rather than copying third-party RTL into `rtl/`.

### HW-15: GeNoC generic network correctness and deadlock prevention

**Standing: published ACL2 mechanization.** Freek Verbeek and Julien Schmaltz,
*Formal Validation of Deadlock Prevention in Networks-on-Chips*, ACL2 Workshop
2009, building on GeNoC by Julien Schmaltz and Dominique Borrione. The
[community-book artifact](https://github.com/acl2/acl2/tree/4cc2d5df172c792988a8031d8955686fad38d186/books/workshops/2009/verbeek-schmaltz/verbeek)
includes generic routing, scheduling and synchronization obligations, plus a
circuit-switched instance. `genoc-is-correct` is in
[generic-modules/GeNoC.lisp](https://github.com/acl2/acl2/blob/4cc2d5df172c792988a8031d8955686fad38d186/books/workshops/2009/verbeek-schmaltz/verbeek/generic-modules/GeNoC.lisp).
The [Readme.lsp permission field](https://github.com/acl2/acl2/blob/4cc2d5df172c792988a8031d8955686fad38d186/books/workshops/2009/verbeek-schmaltz/verbeek/Readme.lsp)
explicitly states **GPL-2.0-or-later**, copyright 2009 Verbeek and Schmaltz.
The collection-level `books/LICENSE` delegates terms to individual books.

**Reuse:** reference for functional delivery and progress obligations inside
R-15-211/R-15-228's future NoC model. ACL2 functional instantiation provides a
useful example of proving a generic network theorem once and discharging
concrete scheduler/routing constraints. It does not establish TDM timing
noninterference, bank isolation, capability tags or local failure semantics.
The artifact's ACL2 release compatibility is not replayed. Its reciprocal
license and foreign proof logic rule out direct source integration under the
present project policy.

### HW-16: riscv-coq execution and semantic-composition lemmas

**Standing: established Coq RISC-V ecosystem library.** MIT authors and
contributors; edition `fa95ba9007846d0af8294fe2e277c81e829b5fbb`.
[src/riscv/Utility/runsToNonDet.v](https://github.com/mit-plv/riscv-coq/blob/fa95ba9007846d0af8294fe2e277c81e829b5fbb/src/riscv/Utility/runsToNonDet.v)
contains `runsTo_trans`, `runsTo_weaken` and `runsTo_det_step` over a
parameterized state/step relation. The `Platform/` directory has explicit
minimal and MMIO machine instances. The actual
[LICENSE.txt](https://github.com/mit-plv/riscv-coq/blob/fa95ba9007846d0af8294fe2e277c81e829b5fbb/LICENSE.txt)
is **BSD-3-Clause**, copyright 2017-2018 MIT; the institution name is not an MIT
license election. It depends on `coqutil`; local version compatibility is not
measured.

**Reuse:** possible small generic lemmas for the R-05-019b/CJ-RTL-SAIL
composition layer once its relation exists. The RISC-V machine instances and
decoder are not authoritative substitutes for Sail. No present local
obligation is discharged simply by importing this file, and adding the whole
library for unused generic lemmas would not be a drop-in integration. The
existing Bedrock2 lineage is an integration precedent, not proof that this
capability machine already has the same connection.

## Context-state analysis and leakage-contract composition

### HW-17: Sailor dependency analysis and context-switch test generation

**Standing: published analysis and test generator; selected bounded adapter
starting point.** Neelu S. Kalani and coauthors, [*Save what must be saved:
Secure context switching with Sailor*](https://www.usenix.org/conference/usenixsecurity25/presentation/kalani),
USENIX Security 2025. Source edition
`55faed606bdff9655be32681384dc4e748c0cec7` contains the
[trace parser](https://github.com/neeluk7/sailor_artifact/blob/55faed606bdff9655be32681384dc4e748c0cec7/src/parse_isla_traces.py),
[CSR classifier](https://github.com/neeluk7/sailor_artifact/blob/55faed606bdff9655be32681384dc4e748c0cec7/src/analyzer.py)
and [test generator](https://github.com/neeluk7/sailor_artifact/blob/55faed606bdff9655be32681384dc4e748c0cec7/test-generator/generate_tests.py).
The classifier combines direct access with instruction-state dependencies to
identify state requiring preservation across security domains. It supports
U/S/M modes; the generator specifically consumes U-to-U results. Unclassified
read/write uses are treated conservatively, and a source TODO substitutes the
floating-point status disposition for missing vector-status analysis. Those
fallbacks are limitations to qualify, not a complete vector-state inventory.

The exact edition's [LICENSE](https://github.com/neeluk7/sailor_artifact/blob/55faed606bdff9655be32681384dc4e748c0cec7/LICENSE)
and [README](https://github.com/neeluk7/sailor_artifact/blob/55faed606bdff9655be32681384dc4e748c0cec7/README.md)
state Apache-2.0 for the artifact. The tree includes separate gitlinks, notably
Isla `9c0d65141f9032f03f20cdb13cab29b31ea37deb` and Sail-RISC-V
`9454e6e85afbae871a71ec3dfd203f5809c4d243`; their notices and patches require
individual readings before incorporation. The README's toolchain uses OCaml
4.14.1 and rustc 1.86.0 and requests separately downloaded traces. Neither that
closure nor compatibility with the [local Isla lock](../../../tools/sail-isla/lock.json)
is replayed here. Adaptation uses the local canonical model and existing
toolchain; the donor's patched ISA and toolchain need separate qualification
before use.

**Substitution and consumer:** use the parser/classifier and test-construction
pattern instead of authoring another dependency analyzer if M4.4b-ii/b-iii's
broader state inventory needs one. The [context-state starting-point
disposition](../../background/architectural-alternatives.md#context-state-analysis-starting-point)
records the displaced fresh-analysis route. The existing generated register
inventory, restore emitter and corpus remain the production path. A donor
adapter must read local-model traces and classify two CHERI compartments both
in M-mode using their authority, not infer distinguishability from privilege
mode. Extend the state vocabulary to merged values/tags, out-of-file capability
registers, pending-state installation and admitted V/M state. The profile and
[service contract](../../implementation/contracts/service-authoring.md#2-single-kernel-instance)
own which state is nameable and which is restored or cleared. A classifier's
finding that a register is insensitive never exempts it from R-07-015's total
write rule.

The first adapter comparison must reproduce the existing bounded scalar roster,
then exercise an indirectly modified state field, a tagged capability and a
class-specific clear. Intentionally omit a field from the adapter's input and
omit its restore/clear from the generated target: coverage refusal and the
existing target oracle must expose those defects. Reuse the corpus's trace
reader and emitter rather than adding a second target harness. Record model,
trace schema, source pin, unknown-state disposition and generated cases. If the
adapter cannot enumerate local accesses or costs more than the state-specific
controls it replaces, retain the existing path and stop the adapter. No analyzer
output establishes restoration, revocation completion, schedule order, timing
isolation or a proof of noninterference.

**Estimate boundary:** no range reduction is assigned to M4.4's remaining
children by this source reading. Their existing work already includes generated
inventory and target controls, while local authority classification, schema
adaptation, dependency acquisition and completeness checks are still unmeasured.
Price those acts only if the missing or repeated analysis actually selects the
adapter; credit only the removed fresh-analysis/test-authoring work and retain
all implementation and acceptance joins. The landed scalar work earns no second
reuse discount.

### HW-18: Granite hardware/software leakage-contract composition

**Standing: inspectable Rocq development with an unresolved dependency closure;
selected composition reference.** [*Granite: A Modular Methodology for
Foundational Verification of Hardware-Software Leakage Contracts*](https://arxiv.org/abs/2607.27480),
July 2026. At `cd302ac10b18b3ddb82382afaaff7d2d5e003e12`,
[isaSpec/LeakageRefinement.v](https://github.com/mit-plv/granite/blob/cd302ac10b18b3ddb82382afaaff7d2d5e003e12/isaSpec/LeakageRefinement.v)
separates instruction semantics, an allowed leakage interface and public
implementation observations. Its driver-machine equivalence and secret
independence premises make the intended composition boundary explicit.
[isaSpec/Demo.v](https://github.com/mit-plv/granite/blob/cd302ac10b18b3ddb82382afaaff7d2d5e003e12/isaSpec/Demo.v)
contains a concrete `noninterference` theorem for its Salsa20 binary on its
Quartz implementation: equal public inputs imply equal public outputs across
two secret initializations. The displayed assumption report names functional
extensionality and parameterized instruction/data-memory specifications. This
source report is evidence to re-audit, not a local replay verdict.

The exact edition's [LICENSE](https://github.com/mit-plv/granite/blob/cd302ac10b18b3ddb82382afaaff7d2d5e003e12/LICENSE)
is MIT, copyright 2025 stellamplau. Its
[README](https://github.com/mit-plv/granite/blob/cd302ac10b18b3ddb82382afaaff7d2d5e003e12/README.md)
names Rocq 9.1.1, stdlib 9.1.0, stdpp 1.13.0, bitvector 1.11.0 and
record-update 0.3.4. The [local locked prover](../../../tools/opam/rocq.lock)
is unchanged. The artifact's `quartz` gitlink is
`9f6251db92234ad3b901977a81de4445b7b0b0c4`; its
[.gitmodules](https://github.com/mit-plv/granite/blob/cd302ac10b18b3ddb82382afaaff7d2d5e003e12/.gitmodules)
names `mit-plv/quartz`, branch `stellal/stdpp`. Public commit and raw-source
requests for that exact Quartz revision return 404 on 2026-10-12. Thus the
selected source lacks a qualified reproducible closure; a different Quartz
revision must not be substituted silently. Quartz and all other dependency
terms still need their own file-level readings.

**Reuse and qualification:** begin the hardening leakage-composition design
from this separation of semantics, allowed leakage and implementation
observations. First recover and inspect the exact dependency, replay the
concrete donor theorem in a contained environment without changing the locked
prover, and audit its elaborated assumptions. A bounded local experiment then
states the leakage projection over canonical Sail behavior and the selected
RTL observation relation, with capability/tag state and the profile's bank and
fixed-latency rules explicit. A secret-selected bank or secret-dependent latency
must be a refusing construction; equal allowed leakage must have a positive
witness. Only successful transport replaces a named generic composition lemma
package. The local hardware refinement, memory premises, binary CT producer,
and actual secret-handling code remain obligations. This digital trace theorem
supplies neither numerical WCET magnitudes nor R-15-053a's glitch/transition
probing-model and masking composition. No priced cell or proof status changes
before closure and the local transport are qualified.

### HW-19: NoC-Out generated-network proofs, reference only

**Standing: August 2026 preprint; exact code edition and grant unresolved.** Max
Kurze, František Farka and Sebastian Ertel, [*NoC-Out: A Formally-verified
Network-on-Chip Library for Rule-based Hardware Designs*](https://arxiv.org/abs/2608.24478).
The [paper](https://arxiv.org/pdf/2608.24478) describes a Rocq/Kôika generator
for parameterized torus networks, refinement and delivery/liveness proofs, plus
Read-After-Write semantics and modular proof machinery. Its [§5.2](https://arxiv.org/pdf/2608.24478) arbiter selects
among live requests using a priority pointer that advances after selection.
Axiom 5 requires immediate handling of arriving packets at every output. The
paper states that an artifact exists, but this reading does not qualify an
immutable matching code revision, its dependency closure or source license.

**Disposition:** retain as a reference for modular HDL/network reasoning;
reject the generated NoC as a replacement for the local interconnect. Its
request-dependent arbitration differs from the fixed, non-work-conserving
per-core grant schedule, and eventual delivery under immediate output acceptance
proves neither the local bounded grant rule nor timing noninterference. CJ-ISOL's
bank/tag/ring observations and failure behavior still need their local theorem.
Reopen a narrow proof-mathematics adaptation only after source and terms qualify,
with a fixed-schedule instantiation and explicit local observation relation.
No local work item is removed or estimate reduced by the paper alone.

## Renewed switcher source qualification

### HW-20: Griotte call/return and relational compartment reasoning

The November 2026 Griotte report says the authors completed proofs of thread
and compartment isolation and no-capture for the upstream CHERIoT RTOS
switcher, using Rocq, Iris and `sail-to-rocq` extraction of the authoritative
CHERIoT Sail ISA. The report links `entry.S` at
`e2dad05078bd25ed6f1ab993e14f332aa8c20557` and assumes correct loader
initialization. It does not pin the Sail and extraction inputs or publish a
matching proof revision with a replay closure, theorem inventory and assumption
audit. The linked assembly identifies the implementation the authors discuss.
[Author report](https://cheriot.org/verification/2026/11/24/griotte-verification-effort.html) ·
[Upstream switcher](https://github.com/CHERIoT-Platform/cheriot-rtos/blob/e2dad05078bd25ed6f1ab993e14f332aa8c20557/sdk/core/switcher/entry.S)

The verification found failures in saved-context retirement and stack
isolation on a fault path. Its scheduler model treats scheduling choices as
untrusted for integrity and confidentiality. Carry the corresponding local
invariants into [R-15-069](../../spec.md#r-15-069) and CJ-CERISE qualification.
An exited or cancelled activation has no resumable authority. A fault or slot
cut during a partially initialized call leaves its protected stack and
continuation inaccessible until cleanup has completed. The local loader,
canonical machine, [switcher cancellation](../../spec.md#r-07-020) and
[kernel fault path](../../spec.md#r-15-073b) own the premises and observations.
Include bounded controls for stale saved authority and incomplete cleanup on
those paths.

**Public replay candidate.** June Rousseau, Aïna Linn Georges, Jean
Pichon-Pharabod and Lars Birkedal's September preprint presents a
continuation-based logical relation for isolated compartments with unknown
code and a switcher on an idealized capability machine. The public repository
describes this model and its proof. Its licence and proof metadata apply to
this candidate only. [Preprint](https://arxiv.org/abs/2609.01110v1) ·
[Public artifact](https://github.com/logsem/griotte)

Source edition `eb41dda1046315f85f05e027f69684800b7f5acb`
(2026-10-11) supplies unary `fundamental` in
[logrel/fundamental.v](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/theories/logrel/fundamental.v),
`switcher_cc_specification_gen` and `switcher_ret_specification` in
[the call](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/theories/switcher/switcher_spec_call.v)
and [return](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/theories/switcher/switcher_spec_return.v)
proofs. Its later binary development includes
[`cmdc_conf_adequacy`](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/theories/case_studies_binary/confidential_cmdc/cmdc_adequacy_binary.v):
two admissible initial memories differing in their secrets either both reach
`Halted` or neither does. This is a precise confidentiality observation for the
donor's example, not cycle equality, a trace theorem about device observations,
or this platform's noninterference theorem.

The actual [LICENSE](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/LICENSE)
grants BSD-3-Clause outside `extra/`; the edition's
[dune-project](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/dune-project)
instead declares `expat`, an attribution/metadata discrepancy to retain in the
qualification record. Its `machine_utils` gitlink is
`56d2f2b6d9373f1349f8689455715f168dd86ece`. The exact dependency still has no
license instrument in its recursive inventory; the existing
[third-party refusal](../../../THIRD-PARTY.md#proof-and-lowering-references)
therefore still applies before replay or incorporation, pending
[the open upstream license request](../../implementation/upstream-prs.md#upstream-46).
A parent's permissive
grant is not substituted for that repository's terms. The edition's
[opam](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/opam)
pins Rocq 9.1.1, stdlib 9.0.0, Iris 4.5.0, stdpp/bitvector 1.13.0 and Equations
1.3.1+9.1. The local lock instead has core 9.3.0 and stdlib 9.2.0; no compatible
closure is demonstrated. The donor's
[assumption commands](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/theories/assumptions.v)
are commented out by default. Its README reports functional extensionality,
`MachineParameters` encode/decode laws and case-study layout premises; reading
that report supplies no elaborated local assumption audit.

**Adaptation boundary:** retain its continuation-based relation, call/return
contracts and adversarial examples as the starting comparison for R-15-069 and
CJ-CERISE. The public candidate's call specification requires `PC` to hold
`WCap XSRW_`,
combining execute, system-register access and store. The
[local permission lattice](../../hardware/isa-profile.md#41-the-capability-format)
forbids Store together with Execute, so this precondition has no direct local
instance. The donor's
[abstract words](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/theories/opsem/machine_word.v)
and [permission products](https://github.com/logsem/griotte/blob/eb41dda1046315f85f05e027f69684800b7f5acb/theories/opsem/permissions.v)
also are not the 64+1 encoding: 36 address bits, four otype bits, five permission
bits and the 5/8/6-bit bounds fields. Its abstract encoding laws prove neither
total decoding of those 19 bounds bits nor the local malformed-word and
per-load hardware-revocation behavior. Logical-world revocation must not be
credited as the latter. A transplant must use the admitted canonical-Sail
connection, finite local otypes, actual sentry/ABI primitives and clear rules;
interrupts, composition scheduling and timing remain separate joins.

Once first-party terms permit qualification, compare one known-to-unknown call
with a permitted forward/return sentry and the actual stack/register-clearing
path. Check refusal of a writable executable PCC and of an expired stack
authority. The admissible comparison uses the local permission lattice and
canonical machine. Replay of the public candidate still requires a qualified
dependency closure, and transfer still requires a local proof of the mapped
call contract.

## Capability reachability from a development snapshot

CheriTree traverses tagged pointers from a selected compartment's state and
reports the permissions that cover each address interval. In its tcpdump case,
the result exposed transitive access through an argument that callers treated as
opaque. Use this method to check the authority visible in one concrete execution
state against the composition that authorized it.
[Gao et al., CCS 2026, §7.1](https://arxiv.org/html/2609.36731v1#S7.SS1)

The [bounded host reader](../../../tools/vos/capability_reachability.py) uses
small fixtures. A fixture names one principal, its root capabilities, the
tagged and untagged granules in its declared readable RAM, the applicable
revocation bits and a manifest-derived
expectation expressed as allowed physical intervals and permissions. Cap the
first fixture at 64 granules and eight roots. Supply effective capability
readings and expected load outcomes from the [Sail capability
model](../../../model/model/core/cap_common.sail) and [capability
load](../../../model/model/extensions/CHERI/cheri_mem.sail), or use explicit
synthetic facts identified as such. Decode results carry the tag, bounds, cursor,
effective permissions and seal state. Include device-backed and sealed edges
only as opaque boundaries in this pilot.

Traverse only whole aligned capability granules readable through the current
capability and only when it permits loading capabilities. Enqueue the effective
loaded value after permission attenuation and revocation, with its parent edge.
Keep distinct effective permission sets during traversal, including two readings
of the same granule through different parents. At a fixed point, split intervals
at their endpoints and report the union of the checked permissions on each
unsealed interval, with a shortest witness path for each excess right.
Sealed entries can appear as callable endpoints. Their target state remains
outside this data-reachability calculation.

### Who can reach a range

Invert the traversal for an explicit half-open physical interval across a
declared set of principals in one stopped state. Split at permission boundaries,
show shortest witnesses for held rights and distinguish excess from allowed
access. Compare two states over the same interval, reporting gains and losses
even when only a right changed. Reject inconsistent observations and leave
missing coverage unknown. Never infer absence from an omitted principal or
attribute a sealed endpoint's effects to direct access. Check overlap,
attenuation, revocation, incomplete coverage and reuse with bounded fixtures.
Installed claims require independent, complete inventories at both stops.
This offline development query adds no grant history to the running system.

Run the [range query](../../../tools/vos/capability_reachability.py#query_range)
on the [example composition](../../../tools/tests/fixtures/capability-reachability/composition.json)
and [snapshot](../../../tools/tests/fixtures/capability-reachability/snapshot.json)
from the checkout root. Both decimal and hexadecimal addresses work.

```console
python tools/run.py capability-reachability --range 0x80 0x90 tools/tests/fixtures/capability-reachability/composition.json tools/tests/fixtures/capability-reachability/snapshot.json
python tools/run.py capability-reachability --range 128 144 roster.json before.json --after roster.json after.json
```

The first example exits 1. The caller can write the entire interval through
the capability loaded at address 64 from `arg`. Its policy allows writes only
from 136 onward. Each witness starts with a root name, followed by the load
addresses. An empty holdings list covers only the declared principals and
`checked_permissions`. The [single-principal formats](#snapshot-comparison)
retain their existing permission vocabularies.

For the second example, supply two observations of a common population.
The [two-principal test](../../../tools/tests/test_capability_reachability.py#_roster)
builds such inputs from the example files.

- In the composition, set `schema` to `q49b-synthetic-roster-v1`. Replace
  `principal`, `roots` and `allowed` with a `principals` object mapping each
  name to its own `roots` list and `allowed` intervals. Use up to eight
  principals with the version 2 permissions.
- In each snapshot, set `schema` to `q49b-synthetic-stop-v1`, omit `principal`
  and key `roots` by principal, then by root name. Set `composition_sha256`
  to the lowercase SHA-256 digest of that stop's exact composition bytes.
  All principals share the same memory, revocation and handoff observations.
  Capture retired roots explicitly with clear tags.
- Both stops must agree on principal names, address width and checked rights.
  The report lists `gained`, `lost` and `retained` rights on the union of
  both sets of boundaries. A different shortest path or a policy change can
  alter the witness for a retained right. The query cannot distinguish
  successive objects at one address with identical holders and permissions.

An excess right in the requested interval at either stop or a surviving
handoff holder anywhere in the supplied inventory causes exit 1. Missing
or inconsistent inputs yield `incomplete` and exit 1 without any intervals.
An exit of 0 applies only to the supplied synthetic observations.

### Checking individual slots

The [version 2 roster](../../../tools/tests/test_capability_reachability.py#_slots)
also checks the raw contents of every declared root and RAM slot. Use
`q49b-synthetic-roster-v2` and add `slots` to the composition. Its `roots`
and `granules` follow the snapshot layout. Specify a tagged capability
for each required grant and `null` wherever the tag must be clear. Keep
the same snapshot format, with a decoded value even for a cleared slot.
Supply the expectations independently of that snapshot.

The [comparison](../../../tools/vos/capability_reachability.py#_check_slots)
checks bounds, cursor, permissions and seal before attenuation or revocation
and outside the queried range. This catches two exchanged grants even if
the effective rights on every byte stay the same. For example, if two
roots have different cursors within the same bounds, exchanging them
produces two slot mismatches. The report keeps the effective rights and
names each discrepancy by principal and root or by physical address.
The command returns `slot-mismatch` and exits 1 for a difference at either
stop. A required vacancy checks only the tag.

When comparing two stops, supply both version 2 rosters with the same
root names per principal, RAM addresses, device intervals and handoff
coverage. Change the required grant to `null` when retiring a root. Dropping
the slot instead leaves the comparison incomplete. The [permutation
controls](../../../tools/tests/test_capability_reachability.py#_slot_permutations)
check the exact names and addresses reported for every exchange in the
fixture. Installed use still needs independently acquired slot inventories.

### Old and fresh grants in the signed replay

Run `python tools/run.py capability-reachability --retirement` to follow
the kernel's first old and fresh grants. The [reader](../../../tools/vos/capability_reachability_retirement.py#retained)
checks the [retained observations](../../implementation/retained-evidence/m71-cleanup-grants-20261230/grants.json)
against the [installed recipients and their execution windows](../../../tools/composer/README.md#observing-installed-grants-through-restart).
It reports the source slot, loaded word and destination register at each
load, and the bounded rights held after each step. Each register enters the
comparison at its first observed load.

The old root reached `c17` before bitmap publication. The subsequent load
from that same tagged slot returned an untagged value in `c16`. The fresh
load then gave `c16` a different writable range while `c17` still held the
old one. The old right disappeared from this pair only at the explicit
clear. The [controls](../../../tools/tests/test_roster_grants.py#_image)
change the observed source slot, destination, filtering and order and check
that each discrepancy prevents the comparison.

The reader infers each carried register from the
[installed instructions](../../../tools/vos/scalar_wiring.py#_Wiring.restart)
between loads. The [resident tag check](../../../tools/vos/lifecycle_target.py)
confirms the clear, whose instruction order the report leaves unknown.
The [stopped comparison](#stopped-scalar-authority-on-the-signed-development-image)
observes the clear directly and includes the rest of the scalar register file.

### Stopped scalar authority on the signed development image

Q49b-iv starts from the [installed grant replay](../../../tools/composer/README.md#observing-installed-grants-through-restart).
Capture the actual single-hart model before the first instruction, at each
supervisor entry and on both sides of revocation and retirement. The host
emulator may inspect this state between steps only when explicitly requested.
Keep commit bytes unchanged. Capture the PC, merged register file, PCC,
next PCC, machine trap capabilities, every tagged RAM word and the complete
revocation bitmap. An absent RAM address in a complete sparse scan means
that its tag is clear. It says nothing about its data bytes.

Compare the stops with the installed slot and register predictions and
the independent commit stream in the same execution. Check that the
supervisor receives exactly its declared data grants on every entry,
including after restart. Follow the old and fresh loads through bitmap
publication and the old register through explicit clearing. Refuse an
extra or missing tag, changed word, wrong register or stop, missing
bitmap word and truncated scan. Require the retained image, event,
console and trace digests and HTIF success. Preserve the snapshots for
offline checks and identify the generating simulator.

Run `python tools/run.py boot replay-roster-grants --build BUILD --authority-stops`.
The [schedule](../../../tools/vos/roster_stops.py#Schedule) selects the next
instruction by its zero-based commit order. The [emulator](../../../model/c_emulator/riscv_model_impl.cpp)
writes each snapshot to a new file before that step. Each header gives
the order and PC. Register rows give index, tag and packed word for
c0–c31, PCC, next PCC, MTCC, MTDC and MEPCC, in order. The bitmap
precedes the sparse tagged words and their final count. The
[comparison](../../../tools/vos/roster_stops.py#Observer) separately
tracks committed changes from the initial grants, the device-tree
address in x11 and empty tag memory. The trace supplies the integer PC.
The installed code and transfers supply the expected PCC.

This checkpoint measures the scalar hart and tagged RAM. The full
[installed comparison](#installed-authority-and-isolation-probes) still
needs the device and saved-continuation liveness predicates, authority
paths, independent source changes and the installed production roster.

### Supervisor authority from stopped state

Q49b-v uses Q49b-iv's retained stops and the
[installed supervisor grants](../../../tools/composer/README.md#exporting-the-installed-supervisor).
At every dispatch and timer interruption, start the supervisor walk from
all merged registers and its executing or interrupted PCC. Keep privileged
trap state separate. Compare each saved frame with the interrupted register
file. Admit only understood capability encodings. Account for every tagged
word in the capability-readable regions, including tags in unused stack
slots. Use the observed bitmap to filter loads by the loaded base.

Check the resulting permissions against each physical grant, with independent
write refusals for the manifest and acknowledgment. Report the shortest
path for each reachable grant, including spills. Exercise changed copies
of the stops with an extra live alias, a revoked load, a widened grant and
a misplaced tag. Keep the measured scope separate from the kernel's ability
to use its own trap registers, actual resumability and device completion.

Run `python tools/run.py capability-reachability --supervisor`. The
[reader](../../../tools/vos/capability_reachability_stops.py#retained)
checks the retained manifest, boot identity and physical grant digest
before consuming the stops. It recognizes only the installed encodings,
in-bounds or one-past cursors and the supervisor's return sentries.
At timer entry the interrupted PCC is in MEPCC. The handler has yet to
exchange c31. A subsequent save must add exactly the interrupted tagged
registers to the frame and leave only the private c31 tagged among the
general registers. Untagged RAM bytes are outside this comparison.

The [controls](../../../tools/tests/test_capability_reachability_stops.py)
place the same old grant into spare stack space on either side of
revocation. Only the earlier walk may load that grant. A copy already
in a live register still counts on either side. The separate dispatch
check rejects even a revoked tag on an initially empty stack.

### Supervisor state at privileged transfers

Q49b-viii follows the [installed save and restore slots](../../../tools/vos/roster_slots.py#context_cycle)
and the private supervisor stack through each subsequent stop. At dispatch
require the acknowledgments' policy in x13, the exact merge of the four
data grants and no other nonzero general register. Until retirement
preserve each tagged frame and stack word at the observed boundaries.
Check the frame clears and MEPCC separately from the later stack clear.
At storage and copy entry report every remaining tagged word in these
three regions and the interrupted PCC. Test a changed policy, an early
or late clear, a replaced spill and an unexpected trap grant. A surviving
copy rules out an empty inventory. Raw storage alone cannot decide whether
the scheduler can resume an old continuation or a device is quiescent.

The `contexts` section of `capability-reachability --supervisor` gives
the [observed counts and remaining words](../../../tools/vos/capability_reachability_stops.py#_contexts).
Retirement cleared both frames and MEPCC before the last old register
clear. Stack tags remained until the next dispatch setup. After the last
timer visit, both frames and the stack still held tagged words at entry
to the storage and copy switchers. Storage replaced the trap vector
and cleared MEPCC before entering copy. The switchers receive the
development data root. Their own cleared transfer slots give no basis
for assuming an empty supervisor context.

### Reachability at privileged stops

Q49b-ix uses the same [stopped scalar image](#stopped-scalar-authority-on-the-signed-development-image)
and the [installed slots and handoffs](../../../tools/composer/README.md#exporting-the-complete-development-roster).
At every stop compare the physical tags and words at all bounded grant
slots and the four privileged transfer slots with the preceding installed
stores and clears. A stop precedes its numbered instruction. Check the
empty slots too, including those whose first write comes after the last
stop. Reject a missing, extra, moved or altered grant even if the union
of rights is unchanged.

At reset, kernel entry, timer trap entry, after trap save, through the retirement
stops and at storage and copy switcher entry, walk the privileged hart's
tagged registers and complete sparse RAM scan. Include the trap bank only
with system-register permission. Keep the interrupted supervisor's
[separate walk](#supervisor-authority-from-stopped-state). Recognize only
the installed capability shapes, including the development reset roots
and return sentries. Keep the reset seal and unseal grants confined to
their type names and report them separately. Reject their reappearance
among later grants. Do not follow a sealed entry as a memory grant.

For each issued old and fresh range, distinguish an exact holder from
authority through a wider range, with shortest paths for each effective
permission. Test the loaded base against the captured bitmap.
Identify surviving broad data grants
by register and RAM slot. Check that the interrupted PCC and fresh entry
in their respective frames are reachable through actual load paths while
present. Distinguish an unsealed saved PC from a sealed entry and from
MEPCC. Reject a missing intermediate root, changed seal, undeclared
spill, altered bitmap or unrecognized word in a changed test capture.
Record accessible continuations separately from any decision to resume
one. The development switchers have different authority from their clients.
The result excludes device holdings, untagged RAM bytes, unobserved
instructions and production handoff or reuse decisions.

At the copy switcher stop, also inspect the
[two installed storage banks](../../../tools/composer/README.md#exporting-the-resident-storage-and-crypto-members).
For each bank, start a separate walk at a surviving, loadable reference
to its service state. Require access to that bank's service, store,
medium and read-only input through the observed tags. Reject a reference
to the other bank or to switcher or stack storage, even when it duplicates
rights the privileged switcher already has. Check every observed bank
tag and report shortest paths relative to the service reference. This
conditional walk describes the remaining data structure after the call.
It supplies no active client register observation.

Compare those tags individually against the
[resident client's assignments](../../../components/storage/test/resident_pio_target.c)
and the target layout of the [typed store](../../../components/storage/include/vos_storage_publish.h),
[PIO binding and two receipts](../../../components/storage/include/vos_storage_typed_pio.h).
Require each pointer in the expected field with the exact grant and
cursor. Test every missing and added alias, a changed field cursor and
exchanges that preserve the set of reachable grants. The comparison
covers both banks through their private stacks at the transfer.

Compare consecutive complete tag censuses across the same installed
boundaries. From supervisor dispatch to timer entry, only the private
supervisor stack may change tags. Publication, reloads and clearing the
last old register must preserve RAM tags and tagged words. Clearing the
frames must remove precisely their tags. Between the two switcher entries
only the named storage banks may change the tagged inventory. Reject a
missing, added or moved spill outside the active regions even when it
contains another copy of a known grant. These comparisons concern the
states at the two stops. A transient change between them needs a separate
observation.

Check the exact tagged general registers at the kernel's retirement
stops against the [installed retirement sequence](../../../tools/vos/scalar_wiring.py#_Wiring.restart).
Include the saved stack and link, lifecycle and array cursors, the
bitmap grant and its replacement after the restore clear. The compiler
temporaries at this call site are specific to the retained image.
Require every other general register to have a clear tag. Test tag
insertion, tag loss and altered cursors at each stop.

Compare every stop's [kernel effects](../../../kernel/include/vos_effects.h)
with the [installed bindings](../../../components/supervisor/test/context_join.c).
Require the unit's owned bytes, bitmap and clock grants beside the
[issued roots](../../implementation/contracts/roster-holders.md#expected-holders)
from the first dispatch onward, with no other tagged fields. Reject
missing, misplaced and exchanged fields. Check every adjacent pair of
stops, including trap save and retirement setup. Confine changes during
kernel work to the kernel stack, installed slots, effects and the
supervisor stack and contexts being prepared. Require unchanged effects
through trap save, retirement setup and transfer to storage.

Run `python tools/run.py capability-reachability --supervisor` and
inspect the [privileged report](../../../tools/vos/roster_privileged.py#Installation.compare).
In this replay MTDC leads to the data root through the kernel private
slot at timer entry. After the save, c31 provides that path. The final
old register clear removes the last exact old grant available to the
hart. The wider data root still permits writes across its range. At
both switcher entries, c1 can load the saved supervisor PC and the
sealed restore entry. Clearing MEPCC leaves these paths intact. The only
new tagged words at copy entry are the fields in the storage banks.
The [changed captures](../../../tools/tests/test_capability_reachability_stops.py#_mutations)
exercise the installed slots, effects, transitions and resident pointers.

### Snapshot comparison

The synthetic composition schema selects the comparison. Version 1 checks
read, write and execute, as does the retained copy reader. With
`q49b-synthetic-composition-v2`, the same `allowed` intervals must name
every permitted right in the [reader's vocabulary](../../../tools/vos/capability_reachability.py).
The version 1 snapshot binds the exact composition bytes in both cases.
Check effective rights after attenuation. An extra capability store over
already writable bytes must have its own witness. When a shorter indirect
route and a longer alias lead to the same authority, narrowing the root
to exclude the shortcut must expose the remaining path. These
[fixture controls](../../../tools/tests/test_capability_reachability.py)
check interval unions. Another grant covering the same interval with the
same right can mask a slot change. Check [individual slots](#checking-individual-slots)
and [installed wiring](#installed-authority-and-isolation-probes) separately.

The acceptance fixture follows a readable pointer to a second bounded area,
terminates on a cycle and reports the exact path to an unexpectedly writable
granule. A paired fixture with weaker load authority removes the writable
result. Other controls cover cleared tags, a live tag whose modeled load is
revoked, an unexercised sentry, two different permissions reaching one granule,
and a missing root, granule or required revocation value. Incomplete input gets
an incomplete verdict. A complete result binds the fixture or snapshot identity,
composition identity, model or synthetic-input identity and root roster. The
output is diagnostic evidence about that state.

Bound the walk by the roots and all effective load outcomes possible over the
captured granules under the modeled permissions. At completion, check that
the observed set contains the roots and is closed under each modeled load
edge, and that every retained path follows those edges from a supplied root.
The iterative construction literature gives the general seeded fixed-point
argument. The finite state bound and complete input justify exhausting the
frontier in this trial.
[Batz et al., LICS 2026](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.LICS.2026.17) ·
[Isabelle formalization](https://isa-afp.org/entries/Iteration_Algebra.html)

A later execution capture must carry complete initial tags and effective root
values, including relevant saved contexts and grant-table state under the
[containment contract](../revocation-qualification.md). The existing
[commit trace](../differential-corpus.md#4-the-commit-trace-schema-version-1)
reports access tags and lacks the complete initial state and PCC authority.
Using that trace alone would lose capabilities that were present before the
trace or never read by the program. Run
[Q49b](../../../PLAN.md#q49) on a stopped development snapshot outside the
production debug lifecycle.

A capability reachable through tagged memory gives a witness for its effective
data permissions. A sealed call can also affect private state through the
callee's declared behavior. Keep the call as an endpoint in the reachability
graph and check a separate observation against its installed call contract.
Bind the observation to the caller, selected sentry, arguments, declared
effect and return or cancellation. For mediated grants, bind the grant and
its live state to the duration of the loan. Track a saved continuation's ability
to resume and a device transfer's effective in-flight extent independently
of a root's tag or grant-window state. An absent observation leaves that
boundary unqualified. A handoff needs the holder inventory and completion
predicate in the [revocation qualification](../revocation-qualification.md#completion-and-reuse-predicates)
and the [R2 join](../rtl-cosimulation-harness.md#8-the-revocation-join).
[Griotte on indirect authority](#hw-20-griotte-callreturn-and-relational-compartment-reasoning) ·
[Mediated grants](../../spec.md#r-08-004c) ·
[Switcher cancellation](../../spec.md#r-07-020)

Use paired observations that hold the tagged-memory graph fixed while a
service effect stays within or exceeds its contract, a live loan is retired or
survives cancellation, a saved continuation is cleared or remains resumable,
and an in-flight transfer completes or survives after its device window starts
closing.
An unobserved sentry's behavior remains a proof subject. These comparisons
qualify the captured transitions and feed the local call, containment and
noninterference proofs.

### Installed authority and isolation probes

VioletOS checks [capability distribution from the code that wires its services](https://github.com/Immortal-Protocols/VioletOS/blob/9dd12980b26fe04e2988a78fe897cfa14e92ebfc/tools/cap_verify/README.md#L5-L51)
and [probes forbidden device and peer accesses in a diagnostic image](https://github.com/Immortal-Protocols/VioletOS/blob/9dd12980b26fe04e2988a78fe897cfa14e92ebfc/targets/qemu/test_guest.py#L9-L59).
Use both techniques with FreeHold's [static distribution and initialization refinement](../../spec.md#r-07-025).
The local derivations follow CHERI operations. A startup dependency, import or
handler edge alone confers no authority.

**M7.1d-ii-b checks the installed wiring.** Before inspecting initializer
output, derive each principal's required grants and permitted effects from
the reviewed interface contracts, capability distribution and placement in
the [selected composition](../../implementation/contracts/boot-roster.md#production-composition-input-and-projections).
For each phase identify the recipient slot, source object, physical extent,
cursor, permissions, seal and permitted entry. Include temporary bootstrap
roots and the point each must disappear. Check each source declaration
against the independent role constraints. For example, even a consistently
regenerated manifest cannot authorize the [supervisor](../../implementation/contracts/production-admission.md#contained-supervisor-and-trusted-lifecycle-split)
to write its acknowledgment or to acquire a kernel root.

Independently reconstruct what the actual initializer and restart code
install, following the selected build's source operations through the
installed instructions and data. Bind each derivation to its source site,
image offset, configuration and input identities. Check all paths, including
aliases, indirect helpers and conditional grants. An unsupported operation,
missing producer or unresolved path leaves the comparison incomplete.
Compare the exact initial and re-granted slots in both directions. Reject
missing grants, excess rights, a changed target and a tagged value left in
an undeclared slot, even if the union of accessible bytes is unchanged.

The [scalar wiring reader](../../../tools/vos/scalar_wiring.py#verify)
reassembles the normal [scalar join](../../../tools/vos/scalar_join.py#execute_case)
and checks its ELF before execution. It decodes the kernel adapter's grant
instructions and checks every capability store before the halt label. It
follows the saved supervisor sentry and copy entry, trap save, old and fresh
root arrays, retirement, active and idle copy contexts and both register
restores. The [supervisor slot contract](../../implementation/contracts/supervisor-context.md#placement-and-publication)
and [copy entry](../../../tools/vos/copy_partition.py#entry) constrain
the two recipients separately. The normal run records the source line,
physical instruction address, slot, bounds, cursor, permission mask and
seal for each checked grant. A change to the source or ELF during the
run invalidates that comparison.

The [host controls](../../../tools/tests/test_supervisor_wiring.py)
assemble the same adapters with traps in place of the unexecuted C bodies.
Each changed source must produce a different ELF and the expected refusal.
For example, a second interrupt-file owner identifies the supervisor slot
and the extra device window even if the service never uses that grant.
The check assumes the reset roots, exact capability representation, C
contracts and preservation of kernel storage between the checked sequences.
The full roster still needs independent placement and wiring for its other
members, coverage of the remaining code paths and the stopped captures below.

**Q49b-ii checks exercised states.** At first dispatch, before and after
retirement, and on fresh entry, match independent stopped captures to the
same image, principal, phase and epoch. Apply the complete-root walk above
and the separate call and device checks. For each excess name the offending
right and interval or endpoint, with a shortest reproducible path from a
root through the relevant slots and effective loads. Show the authorizing
source site or the first divergence from it. Replay each step, including
attenuation and revocation. A missing required grant instead identifies
the expected slot and first absent derivation. Keep static predictions and
observed paths distinguishable. Missing initial tags or a trace of only
successful accesses cannot establish absence.

In a development image, pair a permitted operation with a forbidden one on
the same object. Start with the [manifest read and rejected store](../../../components/supervisor/README.md#read-only-manifest-in-the-target-image),
then exercise the kernel's acknowledgment write and the supervisor's denied
write. Observe the instruction, authority operand, cause and absence of the
forbidden effect. For an attached device check the independent bus observation
as well. A timeout, unrelated trap or missing permitted effect fails the pair.
Account for every difference between diagnostic and installed images. A
probe that changes the authority under test qualifies only that fixture.

Mutate the wiring source one change at a time and rebuild affected products
and bindings while keeping the independent expectation fixed. Widen the
acknowledgment grant, retain a bootstrap root through an alias, redirect a
sentry, expose a write through a second tagged load and restore an old grant
on restart. Also remove a required grant. Require the corresponding mismatch
and witness even when the workload never uses the extra right. Reverting the
change must restore the passing case. A stale digest or failed build earns
no detection credit. These comparisons leave the universal initialization
and noninterference proofs with their owners.

### Read-only supervisor grants across restart

Q49b-iii tests the supervisor's two read-only grants in the
[development roster](../../../tools/composer/README.md#single-image-scalar-replay).
First compare the [signed replay observations](../../../tools/tests/test_roster_grants.py#_image)
with the manifest and acknowledgment bounds. Require both read-only
grants at the first entry and after every kernel acknowledgment. Check
each publication between the preceding trap and the next restore.
Count the two retirement acknowledgments separately, before and after
the restart deadline. This checks the recorded grants. A test of store
refusal requires separate execution.

For that test, start from the retained payload and its installed grant inventory. Enter
the kernel directly. Change only supervisor instructions after the entry
guards and in executable padding. Preserve every load address, grant,
kernel instruction, data initializer and other member. Record the changed
words and the identity of every unsigned diagnostic image.

For each acknowledgment sequence from the first publication through the
fresh start, run separate manifest and acknowledgment store controls.
Require the actual kernel publication, the restored slot and register
values, and successful reads of both objects through those grants.
Check the epoch against the retained lifecycle. The attempted store must
raise the store-permission fault naming its operand at the selected PC.
Reject a changed byte, missing read, different fault, early termination or
continued execution in the supervisor. Require the kernel's fault path to
invalidate the request and report failure. Keep the signed boot verdict
and the complete stopped-state comparison separate.

Run `python tools/run.py boot probe-supervisor-grants --build BUILD`
with a [validated simulator](../../../tools/composer/README.md#single-image-scalar-replay).
The [observer](../../../tools/vos/roster_permissions.py#Observer) checks
the manifest and acknowledgment reads against each kernel publication.
Direct kernel entry changes the timer origin. The two retirement visits
must still fall on opposite sides of the restart deadline. The test writes
the reserved sequence value into the supervisor's writable request slot
so every byte must change when the kernel clears it. The guest reports
failure code 10 after cleanup. The command succeeds only if the simulator
reports that result and all the trace checks pass.

### Authority and effects of the private copy calls

Run `python tools/run.py capability-reachability --copy` to check the
[retained lower-placement executions](../../implementation/contracts/boot-roster.md#terminal-copy-service-cleanup).
The [reader](../../../tools/vos/copy_authority.py#retained) binds the ELF,
model revision, trace and ring declaration to the retained report. It checks
the caller, argument registers, return, trap and terminal cleanup against
the reconstructed loads. It also replays reads from the initial bytes and
subsequent stores, including tag clearing on partial writes.

Each call starts after the caller has written every merged register and
cleared every word of the private service stack. The entry PCC follows from
the checked sentry and the [call semantics](../../implementation/contracts/purecap-abi.md#4-calls-and-returns).
Only the stack can load capabilities. The reader walks the entry state and
the first state at peak tagged stack occupancy. It admits every spilled
tag to the walk, which gives an upper bound even if revocation would mask
a load. It checks actual reloads against the live spills. Sealed links are
opaque endpoints. The instruction checks follow nested returns separately.

For each service memory effect the reader checks the live base register,
instruction word, displacement, access rights and transferred value. It
compares the ordered public writes, source and staged payload reads and
armed exchange with the [one-request protocol](../../../components/copy-service/README.md#executable-boundary).
The fault case spills the caller link and traps before a public write.
The [controls](../../../tools/tests/test_copy_authority.py) change a grant,
spill, reload, publication address, store presence and publication order.

The result covers the service-visible state of these calls under the
single-initiator and recorded-instruction assumptions. Full stopped-state
capture still needs independent initial tags, PCC, revocation bits, saved
contexts, device holdings and the installed composition.

## Hardware-enforced handoff as a negative control

Skadi/Bredi can issue a lock-holder capability for a shared range that suppresses
overlapping CPU and device capabilities while the lock lives. It also banks
register and CSR state for device interrupts so handlers cannot use or overwrite
the interrupted principal's state. Availability still depends on the interrupt
chain. The local use is to choose negative observations for the [revocation
join](../rtl-cosimulation-harness.md#8-the-revocation-join). Check that the handoff
verdict remains pending while overlapping CPU or device authority survives,
including after an interruption before saved-context cleanup. The existing
[containment protocol](../revocation-qualification.md) owns the live register
and in-flight device cases.
[Ackermann and Bugiel, USENIX Security 2026, §§2.2–2.3 and 4.2](https://www.usenix.org/system/files/usenixsecurity26-ackermann.pdf)

## 2026-10-23 bounded hardware handoff

Four concrete next uses survive this renewed online source reading. They refine
the existing inventory rather than commission unpriced implementations:

| Consumer | Reuse choice and next deciding evidence | Remaining boundary |
| --- | --- | --- |
| M0.6f / R-15-007a representation | **Adapt HW-02's statements.** At its recorded edition, `prop_decEnc` preserves raw bits and the input tag. `prop_decEnc2` has no property marker and documents a maximum-exponent/base-bit counterexample; `prop_setbounds_monotonic` starts from root-derived bounds rather than arbitrary malformed words. Compare those distinct questions with the local 19-bit bounds decoder. | Neither root-derived monotonicity nor a raw-bit round trip characterizes every malformed local encoding. The total 32-codepoint permission lattice needs its own order law. No upstream solver result is relabeled as local evidence. |
| U-23 / U-24 / Q22d | **Qualify Kami first, retain Kôika as the comparison.** Re-read HW-07's MIT grant, but its selected example currently uses `cheat : forall t, t`; qualify the restored proof before accepting it. HW-08's exact `compiler_correct` relates a scheduled rule cycle to interpreted circuit register outputs under an external-function interpretation and a correctness-typed optimizer. U-23's bounded build and exact assumption receipt at the current locked prover decides availability; the shipped Kami example cannot supply an empty-assumption result. | Kami's documented Coq 8.12.x and Kôika's lower-bound package constraint establish no Rocq 9.3 compatibility. Kôika's LGPL election remains unresolved. Neither theorem covers the local memory sequencer, Sail relation, textual emission or synthesis; U-24 and Q22d retain those joins. |
| R-15-069 / CJ-CERISE switcher | **Adapt [HW-20](#hw-20-griotte-callreturn-and-relational-compartment-reasoning) to local switcher qualification.** The upstream report motivates saved-context and fault-cleanup controls. The public idealized proof identifies a writable executable PCC mismatch and a halting observation to bound replay after its dependency terms resolve. | The local permission lattice, canonical machine, interrupt/cut semantics, physical reclamation and timing still govern the local theorem. |
| R-15-175 / R-15-179 / R-15-181a ECC | **Reuse [HW-14](#hw-14-opentitan-secded-formal-assertions-and-generator) through the existing OpenTitan gitlink** at its recorded current edition. The inspected Apache-2.0 assertion file assumes at most two injected errors and checks correction/detection for its 39/32 instance. Carry the assumption explicitly into any generated target. | No selected 266/256 matrix/decoder theorem, separate DECTED validity-tag theorem, higher-weight-error guarantee, atomic data/tag commit, fixed-latency or fail-stop connection follows. Instantiate and verify the actual code rather than resize an assertion and call it proved. |

None of these source readings supplies the fixed, non-work-conserving NoC
schedule or its cycle-observation theorem. HW-15 and HW-19 remain references;
request-dependent arbitration does not replace U-03 or CJ-ISOL. No gate, proof
suite, benchmark or donor replay ran for this document review.

## Sequential equivalence witnesses

**2026-12-14.** Tobias Seufert's [SEC-ic3-sim](https://github.com/tobiasseufert/SEC-ic3-sim/blob/0ca9b00f7c670eb941024519a1aa5c12dcd6e2c8/README.md#L77)
emits an AIGER circuit as a certificate. Its [selected Certifaiger](https://github.com/Froleyks/certifaiger/blob/37f731e0ffa1d88ec5474c074d8088a161292d47/README.org#L46),
by Nils Froleyks and Emily Yu, separates reset, transition and property
transfer from the base and inductive step on the witness. Both repositories
carry MIT terms ([SEC-ic3-sim](https://github.com/tobiasseufert/SEC-ic3-sim/blob/0ca9b00f7c670eb941024519a1aa5c12dcd6e2c8/LICENSE),
[Certifaiger](https://github.com/Froleyks/certifaiger/blob/37f731e0ffa1d88ec5474c074d8088a161292d47/LICENSE)).
The solver, translator and library closures need separate qualification.

For Q50k compare the authority commit cycle, enable and recipient across
each pair of implementations under shared inputs. Use the witness as
untrusted data. Prove the encoding and replay the obligations in the
admitted kernel. SEC-ic3-sim excludes invariant constraints and
don't-care resets. Require proof that any transformation preserves every
allowed initial state and trace, or refuse that input. Change the reset
wire and require the corresponding proof to fail. R-17-060b still requires
independent geometry extraction, cell correspondence, every relevant
observation and composition of the RTL-to-gates and gates-to-layout proofs.

## Negative findings and concrete next uses

The strongest immediately useful hardware result is an inventory of exact
proof subjects and their gaps. No newly located hardware proof meets the
drop-in condition of matching a local statement, having a compatible dependency
closure, preserving project licensing, and replaying over the local definitions.
The helper suite in HW-01 is already incorporated with attribution; repeating
that import would obscure rather than close its remaining obligations.

For the missing NoC model, functional delivery, FIFO safety and a static schedule
are separate from noninterference. None of the inspected artifacts proves the
project's shared-island, per-core, non-work-conserving rotation, atomic-RMW slot
bound and tagged-ring observations together. HW-15 and HW-19 are network proof
references;
HW-09 supplies a component invariant. They do not discharge CJ-ISOL. The
physical read/write/refresh/discharge constants, gain-cell retention and
synchronizer reliability still require the measurements the register names.

For ECC, HW-13 separates coding algebra from HW-14's RTL fault-injection
assertions. Neither supplies the independent DECTED tag code, the local
malformed-word fail-stop policy, nor proof that a refresh or discharge commits
data and validity atomically. A modeled trusted sensor in HW-06 also does not
prove transducer accuracy. Likewise, HW-09's AES functionality leaves the
glitch- and transition-extended probing model and masking composition under
R-15-053a/CJ-LEAK open.

The practical reuse order and follow-through conditions are maintained in
[PLAN.md](../../../PLAN.md#hardware-proof-reuse-follow-through). This inventory
retains the source findings and transfer boundaries; it changes no requirement,
completion claim, upstream pin or proof assumption.
