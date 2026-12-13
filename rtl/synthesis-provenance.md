# The Synthesis-Configuration Provenance Record

*What binds each claimed absence to a build rather than to a reading. R-15-103 requires the imported-core half of [the absence contract](../docs/hardware/absence-contract.md) to be discharged by a state enumeration over the elaborated netlist **plus** the synthesis-configuration provenance, and this is that second half: one row per absence, naming the parameters whose values remove it, or stating that no parameter does and why.*

> **Precedence.** [The absence contract](../docs/hardware/absence-contract.md) is the register of absences and this record says how each is taken in one build. Where the two disagree the contract wins and this record is defective. Rule K-76 holds the two against each other in both directions, and holds every parameter named here against the configuration package that states it.

## 1. How to read this

Every row names an absence by the contract's own identifier. The **Binding** column is one of two things and never a third:

- a comma-separated list of `` `Name = value` `` settings, each a field of [the curated configuration package](vos_c_class_config_pkg.sv), whose values are what remove the structure; or
- `n/a`, followed by the ground on which no parameter reaches it.

A row whose binding is neither is a finding, because an absence bound to nothing is exactly the state R-15-103 exists to prevent: a claim that reads as discharged and is discharged by no build.

**`n/a` is not a lesser answer, and three different things wear it.** A structure the imported core never had needs no parameter and gets one kind of ground. A structure the core has and no parameter removes gets another, and that one is authoring work rather than configuration. A structure that is not in this netlist at all, sitting in the interconnect or the memory controller instead, gets a third. The column says which.

**Every value here is one this configuration sets, and every one of them removes.** Nothing in this record adds hardware to the stock core, which is the property [the profile](../docs/hardware/isa-profile.md) and the contract share and the reason the record can be read as a list of deletions.

## 2. The absences the contract enumerates

| Absence | Structure | Binding | Elaborated result |
| --- | --- | --- | --- |
| A-01 | Speculative execution / transient state | n/a: the imported core issues, executes and commits in order and updates no architectural state ahead of commit, so there is no parameter because there is no structure. What it does have is a fetch-ahead buffer and a redirect on a resolved taken branch, which [§5](../docs/hardware/absence-contract.md#5-the-decision-rule-table-freeness)'s table-freeness rule places and [§6](../docs/hardware/absence-contract.md#6-the-fencet-completeness-claim)'s fourth class holds | no checkpoint, rollback or squash module elaborates |
| A-02 | Reorder buffer | n/a: in-order issue is the imported core's shape rather than a setting on it | no ROB module elaborates. The scoreboard is not one and its [§6](../docs/hardware/absence-contract.md#6-the-fencet-completeness-claim) class is owed |
| A-03 | Reservation stations | n/a: as A-02 | no reservation-station module elaborates |
| A-04 | Dynamic direction predictor (BHT / PHT) | `BHTEntries = 0` | `bht` absent |
| A-05 | Dynamic target predictor (BTB) | `BTBEntries = 0` | `btb` absent |
| A-06 | Return-address stack | `RASDepth = 0` | `ras` absent |
| A-07 | Prefetch engine | n/a: the imported core issues no fetch a prior execution's data selects, so there is no request generator to disable | no prefetch module elaborates |
| A-08 | SMT / second hardware thread context | n/a: the imported core is single-threaded by construction | no duplicated architectural register file and no thread-identifier field elaborate |
| A-09 | Instruction cache | n/a **and this one is authoring work**: no parameter deletes the fetch-path cache, which elaborates at every configuration the imported core admits | `cva6_icache` present, over its own tag, data and valid arrays |
| A-10 | Data cache | n/a, on the same ground as A-09 | the five write-through modules present, over the `prim_ram_1p`, `sram_cache` and `sram` instances [`rtl elaborate`](#5-where-the-enumeration-is-taken) reports under `wt_dcache` in the curated arm; those it reports under `cva6_icache` are A-09's, and its row outside every cache counts those neither cache encloses. In the curated arm of the run recorded in `d3f0737a`, whose report has no such row, the whole core's counts are the two caches' sums and neither cache instantiates the other, so the two held every instance there |
| A-11 | Tag cache | n/a: the structure is in the imported tag controller rather than in the core, so it is outside the netlist this record is taken over and outside any parameter this package carries | no tag-cache module elaborates in the core |
| A-12 | DVFS / frequency control | n/a: the imported core carries no PLL, no frequency-scaling state machine and no rail control | none elaborates |
| A-12a | Activity-driven memory power gating | n/a: the structure would sit in the memory controller, which is not this core and not this package | none elaborates |
| A-13 | LR/SC reservation register | `RVA = 0` | `amo_buffer` absent |
| A-14 | TLB / walk cache / page-table-walker FSM | `MmuPresent = 0`, `RVS = 0`, `RVU = 0`, `InstrTlbEntries = 0`, `DataTlbEntries = 0`, `UseSharedTlb = 0`, `SharedTlbDepth = 0` | `cva6_mmu`, `cva6_ptw`, `cva6_tlb` and `cva6_shared_tlb` all absent |
| A-15 | Scalar-FP register file and dynamic rounding-mode state | `RVF = 0`, `RVD = 0`, `XF16 = 0`, `XF16ALT = 0`, `XF8 = 0`, `XFVec = 0` | no floating-point unit elaborates |
| A-16 | Second tag plane | `CheriCapTagWidth = 1` | one tag bit per granule on the data path, and the parameter that would carry a second is set to one rather than left at a default |
| A-17 | Second-class memory maintenance opcodes | n/a: no such instruction exists in the imported decode surface either, so what the audit looks for is a decoder that has grown a case and not an array a parameter removes | no decode path reaches one |
| A-18 | Ensemble link retry buffer or acknowledgement state | n/a: the structure would sit in the ensemble link endpoint, which is net-new authored RTL discharged under R-15-102 and neither this core nor this package | none elaborates |
| A-19 | Ensemble link credit or flow-control counter | n/a: as A-18 | none elaborates |
| A-20 | Ensemble link arbiter or virtual-channel multiplexer | n/a: as A-18 | none elaborates |
| A-21 | Autonomous phase or latency tracker in the ensemble link endpoint | n/a: as A-18 | none elaborates |
| A-22 | Immutable inference module execution/update paths and host mastership | n/a: the optional module and host endpoint are not part of this scalar-core netlist or configuration; Q24 owns complete circuit/board inventory, structural proofs and physical qualification under R-15-228k | not authored or qualified; no current elaboration discharges this row |

## 3. The profile's ISA-visible removals, and the parameters that take them

These are not absence-contract rows. An RTL implementing any of them fails ordinary refinement rather than this contract, so they are recorded here because they are set in the same act and by the same package, and a reader auditing the configuration should not have to decide which half a field belongs to.

| Removal | Binding | Elaborated result |
| --- | --- | --- |
| The `C` extension | `RVC = 0`, `RVZCB = 0`, `RVZCMP = 0`, `RVZCMT = 0` | `compressed_decoder` absent |
| PMP | `NrPMPEntries = 0`, `PMPNapotEn = 0` | `pmp_entry` absent; the `pmp` and `pmp_data_if` shells remain, and that residue is authoring work |
| `Zicntr` and `Zihpm` | `RVZicntr = 0`, `RVZihpm = 0`, `PerfCounterEn = 0` | `perf_counters` absent |
| The S and U rings | `RVS = 0`, `RVU = 0` | carried with A-14 above |
| Asynchronous interrupt delivery beyond the machine timer | `SoftwareInterruptEn = 0` | no software-interrupt path elaborates |
| The debug module and the trigger module | `DebugEn = 0`, `SDTRIG = 0`, `Mcontrol6 = 0`, `Icount = 0`, `Etrigger = 0`, `Itrigger = 0` | `trigger_module` absent, and no debug port elaborates |
| The capability-mode flag, the machine being purecap-only | `RVZcherihybrid = 0`, `RVZcheripurecap = 1` | the hybrid decode path is unreachable, though the mode signals remain in the imported source and their deletion is authoring work |
| The vector and hypervisor extensions and the coprocessor interface, none of which is C-class | `RVV = 0`, `RVH = 0`, `CvxifEn = 0` | no accelerator dispatcher and no coprocessor elaborate |

## 4. What no parameter reaches, and what that costs

The imported configuration leaves cache replacement, PMP wrapper removal and
capability-mode signal removal to the curated RTL.

- **The caches, A-09 and A-10.** They are the largest single item, and no configuration the imported core admits removes them. What replaces them is flat SRAM at fixed latency, which is authored rather than configured.
- **The PMP shells.** Zeroing the entries removes the comparator array and leaves two wrapper modules standing.
- **The capability-mode signals.** Setting the hybrid extension off makes the mode path unreachable, and the signals stay in the imported source until they are curated out.

## 4a. The tag fabric's route, recorded so it is not derived twice

The curated build applies guarded width transformations to exact pinned sources
in its native build directory. The registry checks source and output identities
and replacement counts, retains notices and emits diffs. The transport and
store probe, standalone package checks and curated elaboration cover names,
members and widths. Whole-core absence and correspondence require separate
checks. [Scalar width contract](../docs/hardware/scalar-width-transform-contract.md)

**The capability- and tag-carrying interconnect is curated here as a functional reference and authored under route (a) afterwards**, and that disposition is written down because both readings are otherwise equally available from the artifacts. R-15-092 requires the net-new blocks authored in a formal-semantics HDL and proven, and names the DMA fabric among them; the pinned `axi-cheri-tagcontroller` is described in [THIRD-PARTY.md](../THIRD-PARTY.md) as the functional reference for exactly that block. Whether elaborating the pinned tree is the act R-15-092 forbids is a question neither artifact answers.

It is not. The three-route ladder permits a functional reference before the authored closing block, and R-15-092's *authored* describes the artifact of record. The plan's [§11](../PLAN.md#11-building-an-fpga-from-it-all) places route (a) after the co-simulation gate. R1/R2 still owe the curated fabric's local elaboration and differential campaign; choosing its reference does not establish that those checks have passed.

**The functional reference is the edition the imported datapath selects.** CVA6-CHERI's nested `vendor/zero-day/axi_tagcontroller` gitlink selects `Capabilities-Limited/axi_cheri_tagcontroller` at `173646d5`; Mocha's `hw/vendor/tagctrl.lock.hjson` selects the same edition with its own patches. That edition carries the flat tag store and `axi_tagctrl_reg_wrap.sv` read by [the delta's §2.4](../docs/hardware/rtl-reparameterization-delta.md). The standalone `upstream/axi-cheri-tagcontroller` gitlink follows current upstream work, whose root-and-leaf table and per-stream caches require a different curation. Advancing that survey pin does not change the nested reference selected by the datapath or establish evidence for the newer fabric.

**What that means for an auditor reading this record.** The fabric carries no row in [§2](#2-the-absences-the-contract-enumerates): those rows bind an absence to the parameters that remove it, while this section selects a reference for a structure the curated build must contain. No local FEV, Kôika/Kami refinement or completed whole-fabric differential receipt covers this block. R2's capability-widened commit-trace comparison must establish agreement with the golden model before that evidence can be claimed; it will remain distinct from refinement.

## 4b. The platform devices' route, and what the reference carries that this design does not

The [mapped device port](../docs/hardware/platform-device-contracts.md#mapped-device-port)
connects the UART and logical block wrappers to the composed map and the
synchronous host-image adapter in simulation. The checked request boundary
starts after transport decoding. The core-facing SoC top, physical UART timing,
NAND controller and fabric differential and refinement results remain open.
The Sail fallback still needs alignment to the selected DTB/error routing
policy before a whole-SoC comparison.

**The boot ROM and serial-port sources in `lowRISC/mocha` are route-(c) references for R1c-ii's device work.** That pin supplies no block device, as the source inventory below records. The authored standalone wrappers implement their selected simulation contracts; SoC integration and production-device realization remain open; no completed whole-device/SoC differential receipt, FEV or Kôika/Kami refinement follows from this route disposition. R2/R3 must supply their own corpus and image evidence, which remains distinct from RTL ⊑ Sail proof.

**They carry no row in [§2](#2-the-absences-the-contract-enumerates) and owe none**, on the grammar [§1](#1-how-to-read-this) states: a row binds an absence to the parameters that remove it, and a curated device is a structure the build *contains*. That is the same reading R1a took of the authored capability package and [§4a](#4a-the-tag-fabrics-route-recorded-so-it-is-not-derived-twice) took of the tag fabric, met a third time.

**Device availability at the pin.** The bring-up SoC's vendored OpenTitan tree supplies `rom_ctrl` and `uart`, but no block device. Its `spi_host` is a controller for an attached card; the transfer interface belongs to the storage stack.

**What the ROM controller carries that this design does not take is named here rather than discovered at integration.** The reference's `rom_ctrl` is OpenTitan's measured-boot ROM whole: address and data scrambling under a nonce and a key the bring-up SoC states as literals in its own top package and marks as needing replacement before any real deployment, a KMAC-backed digest of the ROM contents, an alert path, and a report to the power and key managers. None of that is this platform's measured boot. R-09-002 puts every stage's measurement in the RoT and R-09-003 puts the first instruction in the RoT's on-die metal-mask ROM, which is a different ROM from the one `platform.boot_rom` places; the KMAC the reference instantiates beside it is configured with masking off and for the ROM check alone, where R-05-004a's masking obligations stand over this design's own crypto core. So what transfers is a ROM behind a bus port, and the integrity construction around it is the reference's own.

R-09-006 requires the RoT to verify the boot payload and place the verified
M-mode image in main SRAM before releasing the boot core. The core fetches its
first instruction from that image. The platform ROM region is read-only data.

## 5. Where the enumeration is taken

The state enumeration this record is the second half of is taken by [`tools/run.py rtl`](../tools/vos/cli/rtl.py), which elaborates the imported core at this configuration and at the stock CHERI configuration and reports the module set, the instance count, the memory-array instances in the whole core, under each cache and outside every cache, and the difference. A cache's array row carries how many instances of it the top reaches, and a cache the top reaches none of is reported absent rather than as a row of zeros. The record states which parameters cause that difference; the tool states what the difference is. Neither is derived from the other, which is what makes them evidence rather than one fact written twice.

**The netlist it is taken over is the scalar core's, and two rows above are stated against that boundary.** A-11 grounds its `n/a` on the tag cache sitting in the imported tag controller rather than in the core, and A-12a grounds its own on activity-driven power gating sitting in a memory controller that is neither this core nor this package. Both are true of the enumeration as it is taken today and both are claims about *where the boundary is*, so the act that elaborates an SoC top moves the boundary and owes those two grounds a re-reading in the same run. Neither is re-stated ahead of that elaboration: a ground rewritten against a netlist nobody has enumerated would be a claim about a build that does not exist, which is the state R-15-103 exists to prevent.
