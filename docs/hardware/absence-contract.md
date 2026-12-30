# The Microarchitectural Absence Contract

Use this checklist to identify forbidden hardware structures and the evidence each build must supply (R-15-021, R-15-100, R-15-100a). The [requirements register](../requirements-register.md#1514-the-microarchitectural-absence-contract) governs the audit (R-05-152).

## Why this document exists

R-18-003b(ii) requires this audit checklist during bring-up. Reviewers can
check the declared absences before the project has release RTL. The checklist
then guides the structural audit of each build. [Audit procedure](#8-running-it-on-day-one)

## 1. What the structural audit establishes <a id="1-what-the-contract-is-and-why-it-is-a-separate-register"></a>

The Sail refinement checks architectural behavior. The absence audit checks
microarchitectural structure, including whether a build contains a dynamic
branch predictor (R-15-098).

The host exclusions support one timing property (R-15-101).

> Cycle-level timing and memory traffic are a function of the instruction stream and architectural state alone, never of prior execution history.

The audit checks a sufficient structural condition for this property by ruling out the listed structures and their state. A cycle-accurate proof of the property itself is outside its scope. Removing a structure avoids the separate proof that partitioning it would require (R-15-105, R-18-012).

A-22 applies separately to the optional inference module. Its [device contract](immutable-module-contract.md) defines the circuit, state and interface obligations (R-15-228k). Module RTL, the netlist inventory and physical qualification remain open.

## 2. Scope of the audit <a id="2-scope-what-owes-this-contract-and-what-does-not"></a>

| Class | Required check | Governing |
| --- | --- | --- |
| [ISA-visible removals](../spec.md#r-15-099), including `vstart` and fault-only-first vector loads | RTL implementing any of these fails ordinary refinement against the frozen Sail model | R-15-098, R-15-099, R-15-039a, R-15-039b |
| [Microarchitectural removals](#3-the-register) | Check structure directly. Architectural behavior alone cannot establish these absences | R-15-098, R-15-100 |

## 3. The register

For each absent structure, check the evidence below using the [method for that block](#4-the-two-discharge-forms). Numbers in the Ground column refer to the [five admission tests](../spec.md#r-15-010) in R-15-010. When declining a redundant protection, account for every function it served in the original architecture (R-15-013a).

| # | Structure | Ground | Netlist evidence sought | Governing |
| --- | --- | --- | --- | --- |
| **A-01** | Speculative execution / transient state | fails admission tests (1)–(3) | no misspeculation-recovery path, no checkpoint or rollback state, no squash logic | R-15-012, R-15-100 |
| **A-02** | Reorder buffer | out-of-order issue removed | no ROB array | R-15-100, R-15-103 |
| **A-03** | Reservation stations | out-of-order issue removed | no reservation-station array | R-15-100, R-15-103 |
| **A-04** | Dynamic direction predictor (BHT / PHT) | fails test (3); prediction is static-only, a fixed function of encoding and displacement sign with **zero mutable predictor state** | no BHT or PHT array | R-15-012, R-15-019, R-15-021, R-15-100 |
| **A-05** | Dynamic target predictor (BTB) | as A-04 | no BTB array | R-15-019, R-15-021, R-15-100 |
| **A-06** | Return-address stack (RAS) | mutable per-core return history. WCET includes the resulting call and return penalty | no RAS or return-address prediction | R-15-019, R-15-023, R-15-100 |
| **A-07** | Prefetch engine | no prefetch request has a software origin; `Zicbop`/`Zihintntl` excluded | no prefetch request generator; every fetch-path state element passes the table-freeness test ([§5](#5-the-decision-rule-table-freeness)) | R-15-046, R-15-100, R-15-103, R-15-104 |
| **A-08** | SMT or a second hardware thread context | fails test (3) | no duplicate architectural register file or thread-ID field in pipeline state | R-15-012, R-15-100, R-15-103 |
| **A-09** | Instruction cache | each [memory class](../spec.md#r-15-247) has fixed latency | no cache data, tag or valid arrays on the fetch path | R-15-100, R-15-103 |
| **A-10** | Data cache | as A-09 | no cache data, tag or valid arrays on the data path | R-15-100, R-15-103 |
| **A-11** | Tag cache | both classes store [validity tags](../spec.md#r-15-247a) alongside data | no tag-cache array | R-15-100, R-15-103, R-15-247a |
| **A-12** | Reactive frequency or rail control (DVFS) | fails test (5). At partition boundaries the schedule selects the island's divider ratio and rail set-point. Only the reset sequencer may retune a PLL | no activity, load or temperature input to any divider, rail or PLL. Frequency control uses only the assigned operating point and mode index. Check every PLL retune path back to the reset sequencer | R-15-100, R-15-103, R-15-188, R-15-195 |
| **A-12a** | Activity-driven bank shutdown or wake-on-access | the per-mode occupancy map fixes which macros and tiers receive power | no per-domain idle or access counter, watermark register, access history in the power controller or address-decode path to a rail enable. Rail state depends only on the mode index and attested power vector | R-15-189a, R-15-189d, R-15-189h |
| **A-18** | Ensemble link retry buffer or acknowledgement state | each frame launches once in its slot. A failed tag stops the link | no retransmit buffer, acknowledgement tracker or timeout counter in the endpoint | R-15-228c, R-15-228d, R-15-228e |
| **A-19** | Ensemble link credit or flow-control counter | fails test (5). A peer's readiness cannot change scheduled launch or arrival times | no credit register, ready or stall input from the wire to the launch path, or back-pressure output | R-15-228c, R-15-228d |
| **A-20** | Ensemble link arbiter or virtual-channel multiplexer | one point-to-point link per endpoint pair carries one frame per slot | no arbiter, virtual-channel state, per-flow queue or queue whose depth varies with peer activity | R-15-228b, R-15-228d |
| **A-21** | Autonomous phase or latency tracker in the ensemble link endpoint | the boot core kernel realigns the follower at a scheduled slot. Analog clock recovery cannot affect launch times | no phase accumulator, latency estimator or endpoint write to an origin or launch instant. Only a capability-checked kernel store can change the frame origin. A leap requires a crypto-core-verified landing. Received frames update only the landing and one-sided arrival-phase reading | R-15-228c, R-15-196a |
| **A-22** | Inference module execution, update or host mastership | the socket permits fixed logic, fixed weights and declared private state without granting host authority | search the board and die for processors, instruction fetch, executable ROM, writable programs or microcode, firmware controllers, mutable weights or adapters, user-data NVM, debug/scan/test overrides, undeclared state or bus mastership. Check the host endpoint for card-selected addresses, interrupt authority, retry, credit or arbitration state. Bind retained state to owners and clearing/reset rules | R-04-010b, R-12-085k, R-15-228f, R-15-228g, R-15-228k |

Confirm these additional absences in the same audit. The [flush-set argument](#6-the-fencet-completeness-claim) depends on A-13 through A-15 (R-15-215). For A-16 inspect tag storage. For A-17 inspect the instruction decoder.

| # | Structure | Discharged by | Governing |
| --- | --- | --- | --- |
| **A-13** | LR/SC reservation register | `Zalrsc` excluded: fails tests (3) and (1); ISA-visible, so refinement failure | R-15-012, R-15-025, R-15-215 |
| **A-14** | TLB / walk cache / page-table-walker FSM | MMU excluded; ISA-visible, so refinement failure | R-15-038, R-15-215 |
| **A-15** | Scalar-FP register file (`f0`–`f31`) and dynamic rounding-mode state | scalar `F`/`D` excluded; rounding is static, encoded per-instruction | R-15-039, R-15-083, R-15-215 |
| **A-16** | Second tag plane for initialization | one validity tag per granule protects pointers. Eager zeroization prevents prior-tenant disclosure. [Definite initialization](../spec.md#r-15-035), HAL and TCB proofs cover data reads | R-15-013, R-15-013a, R-15-035 |
| **A-17** | Second-class maintenance opcodes or decode paths for discharge, refresh, tag maintenance, class migration or tier promotion | the RoT sequences discharge with all relevant requesters held in reset. A fixed-function controller refreshes banks on schedule. `cbo.scrub` checks ECC. Composition fixes class assignment | R-15-247h, R-15-247, R-15-177a |

**Deferred alternatives.** R-15-100b identifies two decisions that could change these exclusions. Each requires an amendment under R-18-034.

- If the R-08-005 load filter and revocation sweep prove too costly, a deterministic generation-tag plane would retire A-16. The extra address-indexed plane would again require storage, DECTED coverage, a Sail invariant, RTL refinement and a design-space parameter (R-15-035).
- If the measured roster still exceeds its executable SRAM budget after R-13-010a, R-13-010b, R-13-010c and R-15-036a, [static code overlays](../background/architectural-alternatives.md#static-code-overlays-a-deterministic-instruction-scratchpad-deferred-until-a-measured-resident-image-fails-the-capacity-budget) would require a runtime loader and reopen the `Zifencei` exclusion (R-13-010, R-15-047). [Refilling cold code](../spec.md#r-15-190a) occurs while requesters are held in reset.

A-09 and A-10 still apply in either case. Overlays use scheduled banks without cache tags, valid arrays, demand fills, misses or application-directed loading.

## 4. The two discharge forms

The block's origin determines the evidence required.

| Block origin | Discharge | Strength | Governing |
| --- | --- | --- | --- |
| Kôika or Kami blocks, including the DMA fabric, TDM NoC and fixed-function sequencers | check a structural predicate over the existing Coq term in the refinement prover | proof using the existing semantics | R-15-092, R-15-102 |
| Imported SystemVerilog, including the CHERI-CVA6 front end, Ara and Gemmini | enumerate state and control paths in the elaborated netlist and record [synthesis settings](../../rtl/synthesis-provenance.md#2-the-absences-the-contract-enumerates) | structural audit, with the [imported-core limitation](../spec.md#r-15-103) | R-15-090, R-15-103 |

## 5. The decision rule: table-freeness

Check the write inputs of every fetch-path state element. A dependence on prior execution fails R-15-104. A static-path buffer whose contents depend only on the fetched stream passes the [table-freeness test](../spec.md#r-15-104) (R-15-022).

Separately, apply the [issue-time authority check](../spec.md#r-15-104a) to the full byte range of every run-ahead request (R-15-104a).

## 6. The `fence.t` completeness claim

The absence audit checks that the RTL inventory is complete (R-15-106, R-17-040). The mechanized refinement must assign each stateful structure in that inventory to exactly one class. An unmapped structure fails refinement (R-15-217).

| Class | Contents | Governing |
| --- | --- | --- |
| Architectural or context-switched | The kernel must restore the complete register file. Omitting a required register fails the kernel proof | R-15-214, R-15-217 |
| Partition-owned | SRAM banks, macros and tiers, TDM NoC slots and per-partition interrupt-file state retain their owners across the switch | R-15-216, R-15-217 |
| `fence.t`-flushed | The store buffer is the sole flush target. It drains SRAM stores within the padded per-class bound. Device acceptance and second-class refresh delays are accounted for separately | R-15-213, R-15-217, R-15-015b, R-15-218 |
| Stream-determined pipeline state | The pipeline drain empties the static-path fetch buffer and decode and execute latches. Apply the [table-freeness test](#5-the-decision-rule-table-freeness) to this class | R-15-217, R-15-104 |

The [register](#3-the-register) excludes the other potential flush targets. The switch eagerly zeroizes vector, matrix and scratchpad state (R-15-215). Device windows require separate teardown or reauthorization (R-15-216).

## 7. Disposition

The audit is a separate bring-up gate alongside RTL refinement (R-15-089, R-15-098, R-15-107). Imported cores rely on structural evidence, leaving the residual risk in R-17-040.

## 8. Running it on day one

An elaborator and the imported cores suffice to begin the audit before the final RTL, Sail model or proof toolchain is available (R-18-012). For each CHERI-CVA6 front end, Ara and Gemmini build (R-15-090), follow these steps.

1. **Elaborate** the core at its intended synthesis configuration.
2. **Enumerate** every state element in the elaborated netlist.
3. **Search** for the forbidden structures in A-01 through A-12a and confirm A-13 through A-17 against the [evidence table](#3-the-register).
4. **Record** the [synthesis settings](../../rtl/synthesis-provenance.md#1-how-to-read-this) that disable each structure. Where no setting applies, give the reason.
5. **Classify** each remaining state element using the [completeness map](#6-the-fencet-completeness-claim). Report any unclassified element.
6. **Apply** the [table-freeness test](#5-the-decision-rule-table-freeness) mechanically to every fetch-path element.

R-15-103 requires steps 1–5 and R-15-104 requires step 6. For Kôika and Kami blocks, express the checks as a structural predicate over the Coq term (R-15-102). Check A-18 through A-21 at the ensemble endpoint and A-22 across the optional module, board and host endpoint. A scalar-core audit alone cannot establish those absences.
