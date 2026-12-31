# The RTL Co-simulation Harness

R2 specifies retirement frames, trace comparison, the R-15-094 bounded model check and the revocation interface.

Version 1 has golden-model and fixture evidence. Version 2 has typed fixtures,
seeded transport controls and [core-produced frames](../hardware/core-port-contract.md#live-scalar-execution)
for selected integer and capability programs. Full corpus co-simulation and
bounded model checking remain open. [RTL evidence](../../rtl/README.md#3-what-each-has-been-held-to-and-what-it-has-not)

## 1. The two halves of one comparison

The emulator writes the reference trace with `--trace-commit`. The corpus manifest records its digest. The RTL trace starts at the core's RVFI port. [Commit trace schema](differential-corpus.md#4-the-commit-trace-schema-version-1)

| Piece | Where | What it does |
| --- | --- | --- |
| Version-1 frame writer | [vos_rvfi_frame.sv](../../tools/rvfi-harness/vos_rvfi_frame.sv) | One line per retirement, in the frame of section 2, converting the destination's register form to its memory encoding through the authored format package's `cap_reg_to_cap_mem` |
| Version-2 frame writer | [vos_rvfi_frame_v2.sv](../../tools/rvfi-harness/vos_rvfi_frame_v2.sv) | One header per hart, ordered retirement and continuation records, and one trailer under the [version-2 wire format](#411-version-2-wire-format) |
| Frame decoder | [tools/vos/rtltrace.py](../../tools/vos/rtltrace.py) | Refuses frames that break their protocol, projects version 1 through [rvfi.py](../../tools/vos/rvfi.py) and carries version-2 effects directly into the commit record stream |
| Frame comparison | [Version 1](../../tools/vos/rtltrace.py#compare_decoded) and [version 2](../../tools/vos/rtltrace.py#compare_normalized_v2) | Version 1 compares a projected trace. Version 2 compares the normalized stream as it decodes the frame. |

**Corpus programs** fetch instructions normally. The version-1 retirement
frame adds trap causes, a header and a counted trailer to the packet fields.
The initial core attachment uses version-2 frames. A malformed or partial frame
fails validation. [Complete agreement](../../tools/vos/rtltrace.py#Comparison.complete)
requires matching records and full consumption of both streams.

**Generated instructions** arrive through the [RVFI-DII socket](#6-generated-streams-over-rvfi-dii).
Sail's [injection path](../../model/model/postlude/fetch_rvfi.sail#rvfi_fetch)
still checks PCC and alignment, but bypasses the instruction memory read.
The v2 packet carries a trap flag without its cause. The [rig](../../tools/vos/vengine.py#adjudicate)
compares the complete projected streams. Packet and retirement frame versions
are independent.

## 2. The frame, version 1

### 2.1 Lines

Text, one record per line, every line ending in a newline and carrying no carriage return.

| Line | Occurs | Content |
| --- | --- | --- |
| `vos-rtl-rvfi 1` | first, once | the format and its version; another version is refused rather than read as this one |
| `P` and its fields | once per retirement, in retirement order | the fields of section 2.2 in that order, space-separated, fixed-width hexadecimal in either case |
| `E` and a decimal count | last, once | how many `P` lines the writer wrote |

Retirement order across commit ports is port order within a cycle. The curated configuration has one commit port, and the writer takes a port count so that a second changes nothing on the decoder's side.

### 2.2 Fields

| Field | Digits | What it must be |
| --- | --- | --- |
| `order` | 16 | the retirement's index in this frame, from zero |
| `pc_rdata` | 16 | the address the retired instruction was fetched from, which is the `I` record's `pc` |
| `pc_wdata` | 16 | the address the next retirement was fetched from, wherever this retirement did not trap, which the decoder holds (section 2.3); not read on a trap, and compared by nothing, the commit trace having no such record |
| `insn` | 8 | the 32-bit word the golden trace records for the retirement; the emitter records zero where no word was fetched |
| `trap` | 1 | 1 on a retirement that took a synchronous exception |
| `cause` | 16 | the `mcause` value where `trap` is 1, and zero on every other retirement |
| `rd_addr` | 2 | the destination register, zero where none is written |
| `rd_tag`, `rd_wdata` | 1, 16 | the two halves of the destination's 64-bit memory encoding, the bits a store of the register writes; both zero where `rd_addr` is zero |
| `mem_addr` | 16 | the address of the access |
| `mem_rmask`, `mem_wmask` | 2, 2 | byte masks shifted to the access's own address: zero, or a low run of one, two, four or eight ones |
| `mem_rtag`, `mem_wtag` | 1, 1 | the tag of the access; only an eight-byte access carries one (R-15-203) |
| `mem_rdata`, `mem_wdata` | 16, 16 | the bytes read or written, lowest at `mem_addr`; bits above the access's width are not compared |

### 2.3 What the decoder refuses

The decoder rejects malformed frames before adjudication—never reporting them as behavioral divergences—and identifies the failing line and reason for each of the following:
- an empty frame, a missing or wrong header, or an unsupported version;
- a missing trailing newline (truncated write), any carriage return, or a line prefix other than `P` or `E`;
- a `P` line with the wrong field count, width, or hex alphabet, or a boolean flag other than `0` or `1`;
- an `order` field not equal to the retirement's sequential index, or a `pc_rdata` not equal to the preceding non-trapping retirement's `pc_wdata`;
- a register index outside `0..31`, nonzero data or tag on a write to `x0`, or a nonzero `cause` when `trap` is `0`;
- a memory mask that is not zero or a low run of 1, 2, 4, or 8 ones, or a nonzero memory tag on an empty or sub-granule access;
- a missing `E` trailer, a trailer count that disagrees with the number of `P` lines, or trailing lines after `E`.

**How `order` and PC continuity interact.** Because the imported RVFI port assigns no `order` (section 3), the SystemVerilog writer generates the sequential count; a retirement dropped *before* the writer leaves no gap in `order`. Instead, the preceding non-trapping retirement's `pc_wdata` exposes the drop at the next retirement's `pc_rdata`. Four drop sites bypass `pc_wdata` continuity and surface at adjudication as a divergence or incomplete stream: the first retirement, a retirement immediately after a trap, a self-loop jump fetched from its own target address, and the final retirement. Because asynchronous interrupts are absent (R-15-099), every trap-handler entry follows a trapping retirement. Once the port supplies its own retirement counter, `order` catches the first three cases directly, while a dropped final retirement still fails completeness.

## 3. What the imported port states, and what the harness must supply

Read at `core/cva6_rvfi.sv`, `core/cva6_rvfi_probes.sv` and `core/include/rvfi_types.svh` of the pinned CHERI-CVA6 datapath. These are obligations on the core-port contract R1b owns and the harness consumes, and each is a finding until that contract states it.

| Frame field | The port at the pin | What the harness needs |
| --- | --- | --- |
| a retirement | `valid` is raised on a synchronous exception only for the three environment-call causes and the capability cause | every synchronous exception retired, so the writer samples `valid` or `trap`, as the pinned TestRIG harness under `corev_apu/tb/tb_testRig_cheri/` already does |
| `order` | declared and assigned nowhere | a retirement count at the port, so the decoder's check reaches the core's side of the writer |
| `pc_wdata` | `mepc` for an `mret` that did not trap, the commit stage's next program counter for an instruction the decoder assigns the `CTRL_FLOW` unit, the instruction's address plus its length for any other, and `mtvec`'s base on a trap | the address the next retirement is fetched from wherever this one did not trap, a capability jump's target and the address `MEPCC` returns to included, so the continuity check of section 2.3 refuses only a lost, repeated or misreported retirement |
| `insn` on a fetch fault | the scoreboard entry's instruction word, whatever the fetch returned | zero where the fetch faulted and no word was fetched, as the golden emulator records it; otherwise a fetch-side fault diverges at the `I` record for a reason that is the port's and not the core's |
| `rd_tag`, `rd_wdata` | `rd_wdata` is declared at the register form's width and filled from the probes' `wdata`, which the probe record declares at `XLEN` | the destination's full register form, or its memory encoding with the tag, through the probe record |
| `rd_addr` on a trap | the scoreboard's destination is reported whether or not the instruction trapped | zero on a trap, as the golden trace writes no register on one |
| `mem_rtag`, `mem_wtag` | no field | the tag of the access from the load/store unit |
| `mem_rdata` | the instruction's result, which is the loaded value after extension | the bytes read; the result serves for a data load, whose low bytes are those bytes, and not for a capability load, whose result is a register form |
| masks on a trap | taken from the load/store unit's request, and nothing clears them when the access faults | zero where the golden trace records no access |
| `mem_addr` | the virtual address | the physical address, which is the same here, the MMU being deleted (R-15-099) |
| `cause` | assigned on every cycle from the commit stage's exception record, valid or not | read only where `trap` is 1, which the writer enforces |

**The writer converts one field and repairs none.** It writes the destination through `cap_reg_to_cap_mem`, applies RVFI's rule that a write to x0 carries nothing (the register form of an all-zero input does not encode to zero), and writes `cause` only on a trap. Every other field is passed through as the port states it, so a port that breaks an obligation above produces a frame that diverges or is refused, never one that agrees because the harness repaired it.

## 4. What a frame compares, and what it cannot carry

For version 1, `rvfi.packet_view` keeps the `T` record and counts the omitted
`S` and `C` records and the second or later read or write under one instruction.
The RVFI-DII rig also omits the trap in the default view that K-85 holds.

**Two consequences follow, and both narrow what a green comparison says.** The CSR and special-register writes a trap makes (`mepc`, `mcause`, `mtval`, `MEPCC`) are not compared; the cause is. And an instruction whose golden records hold more than one access compares the first access the golden trace records and no other, so the harness must report that same access for it; the port states nothing about which access it reports for such an instruction.

**Some retirements have no frame line at all**, and `rtltrace.carry` names each by retirement and reason: an access wider than the eight bytes a curated mask covers, two register writes under one instruction, a read and a write at different addresses, and two traps. `python tools/run.py testrig carry` runs every corpus member on the golden emulator, holds its trace to the manifest's digest, re-encodes it as the frame an RTL would have to write, and reports which members hold such retirements and which instruction words they are; a member with none must come back whole, and every seeded single-field change must then be reported. **Its producer is the golden model**, so what it measures is the adapter over real record shapes and the frame's carrying capacity, never the core.

A retirement the frame cannot hold is still written, carrying the part that fits, so a comparison over it diverges at that retirement rather than agreeing over a stream that skipped it.

### 4.1 The selected observation boundary

The first accepted attachment to the real scalar core uses frame version 2.
Specify and exercise its decoder, writer and current scalar probes before
expanding the core campaign. Version 1 remains available for the earlier fixture
and carrying-capacity comparisons.

Version 2 carries the complete commit-trace schema: each retirement's ordered
register, capability special-register, CSR, memory and trap effects. Its header
identifies the hart; continuation records carry every effect under its owning
retirement, including multiple register writes, multiple accesses, different
read/write addresses and block-width accesses. Preserve tags, exact widths,
memory encodings and trap causes. The schema and its decoder specify complete
group counts, continuation order, per-hart retirement order and PC continuity,
and refuse truncated, duplicated, misordered or unattached continuation records.
Current scalar probes
must supply the actual effects, including trap CSR writes, `cclear`, `creclaim`
and block operations; a missing effect fails the comparison rather than being
elided by `rvfi.packet_view`.

Reuse the existing adjudicator over these full records, with only the commit
schema's existing normalization. Extend the carrying-capacity and writer
fixtures with every effect shape and malformed-group refusal, and seed changes
to each newly carried field. Fixtures and golden-model round trips qualify the
transport only; the corresponding real-core programs still owe complete
comparisons. R1b owns faithful probe values under section 3, and R2 owns their
framing and comparison. The schema can be fixed and current scalar probes
qualified without a multi-hart composition. Device monitoring and ordered replay
across harts remain the later qualification of section 8.

#### 4.1.1 Version-2 wire format

Each file is an ASCII byte stream for one hart. Lines end with LF. Fields use one
ASCII space and no leading or trailing whitespace. Hexadecimal is uppercase with
no prefix. Decimal fields use `0` or a nonzero digit followed by digits and fit in
an unsigned 64-bit value unless a smaller bound is stated.

| Line | Meaning |
| --- | --- |
| `vos-rtl-rvfi 2 <hart>` | One header. `hart` is a 16-digit hexadecimal hart identity. |
| `P <order> <pc> <next-pc> <insn> <trap> <effects>` | One retirement. `order`, `pc` and `next-pc` have 16 hex digits, and `insn` has eight. `trap` is `0` or `1`. `effects` is the decimal continuation count. |
| `D <order> <index> <effect>` | One continuation carrying a complete commit effect. `order` repeats the retirement's 16-digit hexadecimal order. Decimal `index` counts from zero inside that retirement. |
| `E <retirements> <effects>` | One final trailer with decimal counts of all retirements and continuations in the file. |

A retirement's declared continuations immediately follow its `P` line in
execution order. `effect` is one exact `X`, `S`, `C`, `R`, `W` or `T`
[commit-trace record](differential-corpus.md#4-the-commit-trace-schema-version-1).
Register numbers in `X` and `S` fit in five bits. A memory address has one to
sixteen hexadecimal digits and retains its producer's padding. The memory
value has exactly twice its positive byte width in hex digits. A memory access
tag of `1` applies only to an eight-byte granule. A trap cause fits in 63 bits.
The trap flag is set exactly when a `T` continuation is present, and that
continuation is the last effect of its retirement.

The first `P` has order zero and each later order increments by one. After a
non-trapping retirement the next `P` must start at the preceding `next-pc`. On
a trapping retirement `next-pc` is carried but supplies no continuity check.
The decoder refuses unattached, repeated, reordered or missing continuations,
count mismatches, malformed fields and any bytes after the trailer. A producer
that omits whole effects and changes its counts still fails full trace
comparison when the golden stream has those effects. A comparison projects each
`P` to one `I` and uses the original continuation payloads in their wire order.
The common normalizer removes the `I` order before adjudication.

`testrig adapt` selects the decoder from the header. Its version-2 result reports
the hart and compares the complete records. The comparison reads both files
incrementally and keeps the first mismatch with its requested preceding
context. A well-formed comparison counts both streams to completion. Encoding
and a torn final line take precedence over grammar errors even after a mismatch.
Comparison memory depends on the longest input line and the requested context,
independently of retirement count. Focused host controls cover
multi-effect groups, block-width accesses, trap effects, malformed framing and
changes to carried fields. The [version-2 writer](../../tools/rvfi-harness/vos_rvfi_frame_v2.sv)
serializes the probe-supplied order, PCs and typed effects in port order. Its
[scalar inputs](../../tools/rvfi-harness/vos_rvfi_frame_v2_pkg.sv) carry memory
encodings for register writes and preserve per-access widths, addresses, tags and
payloads. The writer requires a zero effect count on a port without a valid
retirement or trap, so an observed effect cannot silently disappear on an idle
port. It checks its configured effect capacity and refuses widths or address
padding that cannot represent the supplied memory effect. The decoder
checks wire grammar and per-hart continuity. `testrig framesim` compares the typed
fixture with the expected commit effects and exercises malformed producer order and
writer bounds under `--controls`. `testrig carry --frame-version 2` checks each
selected golden trace against its manifest digest, reframes every commit effect
and requires whole-trace agreement. The transport check synthesizes hart zero
and fills the next PC from the following trace entry, using the final PC for the
last retirement. For each continuation field it samples valid substitutions
from the sites present in the trace. A protocol error in a seeded frame counts
as a stillborn seed. `cap-memory`, `cap-select`, `cap-reclaim` and `cap-trap`
exercise the block, multiple-write, reclaim and trap paths.

The full manifest passed version-2 carry on the restored Sail executable. The
replay verified each golden digest and detected every sampled continuation-field
change. The record binds the executable, profile, manifest, transport sources
and emitted traces. On Verilator 5.054, `testrig framesim --controls`
reproduced all 16 version-2 fixture records, refused the malformed inputs
and detected all five compiled version-2 writer mutations.
[Digest-checked version-2 corpus transport](../implementation/retained-evidence/r2-frame-v2-carry-20261129/manifest.json), SHA256 `c9473d7d944dcc4d7d26bee2f33f4157ae5cb84c9ac2b540436f8b923dc6d875`.

#### 4.1.2 Scalar register-file write probe

The [GPR probe](../../tools/rvfi-harness/vos_rvfi_gpr_probe.sv) binds to the
staged scalar flip-flop register file. It samples write enable, destination and
the complete capability register value at each write edge. The frozen format
adapter supplies the memory encoding and tag. The probe reports every enabled
write to a nonzero register, including a second write of the same value.
Reset suppresses observation. The register file’s hardwired-zero parameter
identifies the integer/capability file.

With the pinned `upstream/cva6-cheri` checkout populated, run
`python tools/run.py testrig gpr-probe --controls`. The
[component bench](../../tools/rvfi-harness/vos_rvfi_gpr_probe_tb.sv) drives
the actual staged module using the curated scalar configuration. It reads the
addressed register back after every stimulus. The writer takes its X effects
from the bound probe. The bench supplies the six retirement headers.
Verilator 5.054 produced the ten expected records, including four writes.
Truncating write data to XLEN changed the first tagged write. Ignoring write
enable added a write at the disabled port. Both controls compiled and diverged
at their expected effect.

The [scalar bench](../../tools/cheri-equiv/vos_scalar_core_tb.sv) takes
headers from the commit stage and observes register writes, capability
loads and full-granule stores. Other effect classes remain open.

## 5. The corpus-green predicate

**For each corpus member in the declared scope:**
1. The golden emulator run exits with HTIF success and matches the manifest's commit-trace digest.
2. The RTL harness loads the same image, enters at the same initial PC with the same reset capability grants (execute root in `PCC`, `MTCC`, and `MEPCC`; data, seal, and unseal roots in `c1`–`c3`), and stops after the retirement whose store sends the HTIF exit command to `tohost`.
3. The emitted retirement frame decodes without refusal, `rtltrace.compare` against the golden trace is complete, and the RTL HTIF exit status matches the golden verdict.

`python tools/run.py testrig adapt FRAME TRACE` checks frame decoding, trace comparison, and entry/exit completeness for a single member, but does not verify image identity, reset root grants, or the manifest digest.

**Declared scope exclusions.** The plan's predicate covers the shared corpus, but three member classes cannot pass on the scalar core under a version-1 frame:

- **Members with multi-effect or block retirements outside version-1 framing,** enumerated by `testrig carry`. Section 4.1's version-2 frame must carry these effects before the first accepted core attachment.
- **Members exercising vector or FEC units absent from the scalar core.** `testrig carry` identifies members that retire instructions from each dialect family (the vector and FEC units land at M10 after scalar bring-up), though members accessing vector CSRs via scalar CSR instructions still require manual classification.
- **Members exercising unbound SoC platform windows:** the revocation sidecar, refresh/discharge sequencer, two-class memory boundary, RoT peripherals, AIA pending array, and block device, which depend on R1c-ii's SoC top rather than the scalar core.

The gate's run configuration declares any excluded members with their class, and each remains an open finding against R2's predicate until discharged.

### 5.1 First capability comparison <a id="first-capability-comparison"></a>

Run [Q49g's paired workloads](differential-corpus.md#97-generated-workloads-that-complete-capability-memory-accesses)
and the adjacent-granule program with
`python tools/run.py model corpus --capability-traffic --workload-pairs 2 --check-observer`.
The two standing members must first match the Sail manifest. The command
checks each generated arm's successful instruction path against the assembly
and emits a version-2 receipt with source, executable and trace digests,
synthetic observations and the fault site and diagnosis for each control.
The [live scalar comparison](../hardware/core-port-contract.md#live-scalar-execution)
loads each ELF and runs it through the core's fetch path with matching reset
grants and entry PC. Bind the RTL revision, configuration and fetch format
to the workload receipt. Compare each complete
[version-2 frame](#41-the-selected-observation-boundary) through successful
`tohost` exit against its own Sail trace. Canonical fetch gives development
evidence only. [Full curation](../../PLAN.md#rtl-track) requires the dictionary decoder.

**Check the observer.** Both arms must read the same tagged bytes. Only the
restricted arm clears the destination tag. The [generated programs](../../tools/vos/capability_traffic.py)
check scratch bounds but can exit successfully with an incorrect load result.
For each load, compare the [memory response](../hardware/core-port-contract.md#memory-request-boundary-inside-the-core)
or forwarded value with `R`, and read the committed destination independently
of the [write probe](#412-scalar-register-file-write-probe) to check `X`.
On a restricted load, a tagged register indicates a delivery fault. A clear
register tag with a tagged `X` implicates the observation path. Seed each
fault separately, require detection at that load and retain the raw observations.

The [comparator](../../tools/vos/capability_observer.py#compare) consumes a
qualified normalized Sail trace, a complete hart-zero frame and an ordered
[sample](../../tools/vos/capability_observer.py#Sample) per load. Each sample
names the retirement, PC, response path, physical address and destination.
The response and register each carry the tag above the 64 data bits.
The [fixture controls](../../tools/vos/capability_observer.py#controls) synthesize
samples and frames from Sail. They flip each tag in the probe alone and
then in both the observed value and its probe. Actual delivery requires
independent testbench inputs at those two locations.

The [standalone program](../../tools/vos/capability_observer.py#adjacent_source)
retains [cap-memory](../../corpus/cap-memory.s) through its adjacent-granule
check and preserves its success and failure exits. An extra read after the
neighbour check verifies that the overwritten granule remains clear after
the same ordinary store. Compare the whole new image against its own Sail run.
This leaves the original
member and its block operations due under the [corpus predicate](#5-the-corpus-green-predicate).

When R1c-ii binds scheduled memory, replay with separate static scratch
placements in [both classes](../hardware/isa-profile.md#7-microarchitectural-mandates-carried-by-the-profile).
Exercise legal grants on either side of a reserved bulk refresh slot.
Distinguish forwarded loads from bank reads and record pre-grant waits
separately from fixed service latency. Reject a grant during that bank's
refresh, any deviation from the class latency, or any missing,
repeated or changed retirement effect against the matching Sail run.

### 5.2 Compiled client and terminal writes

Run the unmodified [compiled client](../../corpus/gallina-hello.s) through
the [live scalar bench](../hardware/core-port-contract.md#live-scalar-execution)
with `python tools/run.py rtl scalar-run --client`. Load its complete stack
and data image. Compare all fetches, retirements, raw loads, destination
registers, committed stores and bus transactions under the same rules as
the other memory members. Require the [Sail manifest](../../corpus/manifest.json)
digest before comparing the version-2 frame.

The [HTIF store](../../model/model/sys/platform.sail#htif_store) sends
terminal writes before the final exit. For this client accept only aligned
untagged doublewords carrying a single output byte on device one, command
one, followed by the success word. Keep each store in its retirement and
check its physical write and reply. Compare the byte stream observed on
successful replies with Sail's terminal log. Require the final success
word in drained SRAM. A changed or omitted observation must fail the
terminal comparison even if the program still exits successfully. Exercise
both changes on the live bench. This comparison covers the test hook and
the compiled program under canonical fetch. It excludes other HTIF
commands, physical console timing and the full kernel boot.

The [live comparison](../hardware/fpga-bring-up.md#live-scalar-loader)
at `cae13ae81` under Verilator 5.054 matched 2,536 steps, 5,045 records,
326 independently checked loads and 14 terminal bytes for `gallina-hello`.
Changing or omitting the initial byte failed the comparison even though
the execution frames still matched.

## 6. Generated streams over RVFI-DII

An RTL socket campaign needs a separate configuration. The curated core
sets `RVFI_DII` to zero. Enabling injection tests the datapath after fetch
and leaves normal instruction fetching to corpus runs. Use the
[packet encoding](differential-corpus.md#94-a-dialect-of-the-standard-packet-and-not-an-extension-of-it)
for capability tags.

The [v2 server framing](../../tools/vos/rvfi.py#serve_v2) takes an already
connected socket and delegates instruction execution and full reset to the
core adapter. The `VERS` probe returns the legacy-shaped capability reply
without resetting, and the server requires v2 selection before processing an
instruction or ordinary EndOfTrace. It sends a header-only halt for EndOfTrace
and resets before reading another command. Partial commands at EOF, unknown
commands and unsupported selections are refused. The focused `test --only rvfi`
controls check the wire bytes, ordered callbacks and partitioned reads against
fixtures. The live RTL adapter still owns reset state, injection timing and
effect production.

## 7. The bounded model-checking smoke

R-15-094 places riscv-formal/rvfi as bounded-depth evidence and the cheapest bring-up gate, and its acceptance is that it grounds no refinement claim. The smoke is distinct from the Sail-generated SystemVerilog under commercial equivalence checking (R-15-090) and from the Kami/Kôika refinement (R-15-091, R-15-092): it refutes up to a depth and proves nothing beyond it.

**Predicate.** Under a riscv-formal wrapper with unconstrained instruction and data memory responses and reset asserted on cycle 1:
- no declared safety check (`insn`, `reg`, `pc_fwd`, `pc_bwd`, `causal`, `unique`) finds a counterexample within its bound;
- under the fairness assumption that every memory request completes within a bounded number of cycles, `liveness` finds no counterexample within its bound; and
- `cover` reaches a retirement of every in-scope instruction within the instruction depth, preventing vacuous passes on a pipeline deeper than the bound.

**Plan.** [tools/vos/bmc.py](../../tools/vos/bmc.py) declares the check kinds, the liveness fairness assumption, and provisional placeholder depths (to be calibrated and recorded with wall times on the first run once riscv-formal is pinned). `python tools/run.py testrig bmc` prints the plan and its instruction scope from the generated dialect table: the integer computational instructions of the base, M, bit-manipulation (`Zba`, `Zbb`, `Zbs`, `Zbkb`, `Zbkc`, `Zbkx`), and conditional-zero (`Zicond`) extensions. Non-integer constructors in those model files are excluded with stated reasons (capability-authorized loads/stores, PCC-bounded branches, collapsed fences, and capability trap/return paths); any unclassified constructor added to the model is reported as a finding.

**Instruction models owed.** The [riscv-formal reference reading](proof-reuse/hardware.md#hw-12-risc-v-formal-instruction-and-interface-checks) records generated `div`, `divw`, `rem` and `remw` models that evaluate signed arithmetic in a conditional expression with unsigned arms (F-470). Both `remw` and [`remuw`](https://github.com/YosysHQ/riscv-formal/blob/c992aa61fdfe0846c5ed90324c596202a1c69b76/insns/insn_remuw.v#L49-L50) test all 64 divisor bits for zero before computing a remainder at word width. The `xperm4` and `xperm8` models use an unscaled index to select a bit slice. The reference also lacks `czero.eqz` and `czero.nez` models.

Compare the [signed generator rewrite](../implementation/upstream-prs.md#upstream-25)
with the [expression-only repair](../implementation/upstream-prs.md#upstream-65).
The latter leaves the full-width `remw` zero test in place. Both leave
[`remuw`](../implementation/upstream-prs.md#upstream-31) to a separate repair.
For [permutations](../implementation/upstream-prs.md#upstream-26) and
[conditional zero](../implementation/upstream-prs.md#upstream-34), compare
the regenerated models with the register fixtures below. A correction to
generated Verilog alone disappears on regeneration.

The R2 plan must report each of these mnemonics as owing a model while keeping it in the instruction scope. The wrapper or a qualified corrected upstream pin must supply the reference before the instruction checks can run. Qualify word remainders with a zero low word and a nonzero high word, nonzero low-word controls and final result sign extension. Qualify both permutation widths with nonzero in-range indices and zero results for out-of-range indices. Check the plan output and keep correctly modeled unsigned `divu`, `divuw` and `remu` in ordinary scope.

**Dialect scope and core configuration.** The frozen dialect determines
the instruction checks. The [staged decoder](../../tools/rtl-width-transforms.json)
enables `pack`, `packh`, `packw`, `brev8`, `xperm4` and `xperm8` independently
of `ZKN` and rejects `clmulr` (F-471). The imported pin requires those
transformations on every build. The [execution checks](#replacement-instruction-checks)
exercise the resulting configuration.

**Wrapper obligations.** Present riscv-formal signals at `XLEN = 64` using the memory-encoded `rd_wdata` and the port's `order` (section 3); enable the memory fairness assumption only for `liveness`; assemble the instruction list from `bmc.py`'s scope; and supply the replacement models above. Capability tags are checked by co-simulation rather than riscv-formal.

**Prerequisites (each refused until present):**
1. `riscv-formal` pinned under `upstream/` with a license review in `THIRD-PARTY.md`.
2. Yosys, SymbiYosys, and an SMT solver provisioned in the guest lane and recorded in `THIRD-PARTY.md`.
3. The curated scalar core (R1b)—which currently elaborates under Verilator ([rtl/README.md](../../rtl/README.md#3-what-each-has-been-held-to-and-what-it-has-not))—elaborating through the formal front end with working PC, jump, address, and CSR datapaths.
4. The RVFI port obligations of section 3.

### RV64M register result candidates

[The result module](../../tools/rvfi-harness/vos_bmc_m_results.sv) supplies
candidate register values for `div`, `rem`, `divw`, `remw` and `remuw` from
the [curated M-extension execute clauses](../../model/model/extensions/M/mext_insts.sail).
Signed operations compute at the instruction width before result selection.
Word operations read only the low 32 bits of each operand and sign-extend the
32-bit result, including the unsigned remainder. The zero-divisor and signed
overflow cases select the defined architectural values. The
[retirement checker](#replacement-instruction-checks) selects the result
and checks the corresponding RVFI register and PC effects.

[The standalone fixture](../../tools/rvfi-harness/vos_bmc_m_results_tb.sv)
checks signed truncation, overflow, zero and nonzero divisors at instruction
width, and word-result sign extension. Run it from the checkout root in WSL
with the installed Verilator available on `PATH`.

```sh
build=$(mktemp -d)
verilator --binary -j 2 --timescale 1ns/1ps -Wall \
  --top-module vos_bmc_m_results_tb --Mdir "$build/obj" \
  tools/rvfi-harness/vos_bmc_m_results.sv \
  tools/rvfi-harness/vos_bmc_m_results_tb.sv &&
  "$build/obj/Vvos_bmc_m_results_tb"
```

At `7570acae`, pinned Verilator 5.054 compiled the unchanged reference and
fixture with zero warnings under `-Wall`. The twelve operand pairs passed all
thirty register checks. Each of seven independently compiled controls failed
at the expected register assertion. The controls cover unsigned evaluation of
the four signed operations, full-width divisor tests for both word remainders,
and zero extension of the unsigned word remainder. The replay binds the
unchanged inputs, the compiler archive and executable, and each control's
actual build and execution verdict. The retained compiler's makefiles used
the guest's GNU linker through an explicit override. [Pinned RV64M fixture and seven controls](../implementation/retained-evidence/r2-rv64m-pinned-20261202/manifest.json), SHA256 `15d6c3a700c292754398138e1250ffd8cefb5df05f8c3ddcf17a1927397ffe07`.

Formal front-end reading, integration with riscv-formal, and a core retirement
within the bound remain part of the smoke predicate.

### Permutation and conditional-zero register result candidates

The [result module](../../tools/rvfi-harness/vos_bmc_bit_results.sv) supplies RV64
register values for `xperm4`, `xperm8`, `czero.eqz` and `czero.nez`. Every
four-bit selector names a lane in the sixteen-nibble source. Byte selectors
outside `0..7` return zero for their destination lane. The conditional-zero
results use all 64 bits of the condition. These operations follow the curated
[permutation](../../model/model/extensions/K/zbkx_insts.sail) and
[conditional-zero](../../model/model/extensions/Zicond/zicond_insts.sail) execute
clauses.

The [standalone fixture](../../tools/rvfi-harness/vos_bmc_bit_results_tb.sv)
exercises scaled indexing, mixed valid and out-of-range byte selectors, and
both conditions, including a nonzero condition whose low word is zero.

```sh
build=$(mktemp -d)
verilator --binary -j 2 --timescale 1ns/1ps -Wall \
  --top-module vos_bmc_bit_results_tb --Mdir "$build/obj" \
  tools/rvfi-harness/vos_bmc_bit_results.sv \
  tools/rvfi-harness/vos_bmc_bit_results_tb.sv &&
  "$build/obj/Vvos_bmc_bit_results_tb"
```

The fixture also accepts `+vectors=FILE`, with one row of six hexadecimal
words per operand pair. The fields are `rs1` and `rs2` followed by the expected
values for `xperm4`, `xperm8`, `czero.eqz` and `czero.nez` in that order.

The pinned Verilator 5.054 debug build passed the fixture and the 263 operand
pairs generated from 1,052 Sail register writes, with zero warning lines under
`-Wall`. The generator binds each result to its assembled instruction and
checks the target register and tag.
The vector population exercises all byte selectors at each output lane. The
retained simulator and profile match their recorded hashes, and both execute
clause sources match the build inventory. The report lists seven other source
inventory differences, including build and packaging files. All five compiled
controls fail at their expected register assertion. [Bit-result simulation and controls](../implementation/retained-evidence/r2-bit-results-20261130/manifest.json), SHA256 `45be1b48c94d2bb82adbf9bb5aee1f160f362704f37e77290cc90c0e46dd3092`.

The [retirement checker](#replacement-instruction-checks) connects these
results to their encodings. Formal qualification remains open.

### Replacement instruction checks

Run `python tools/run.py testrig bmc-models` with the lane's Sail simulator
and pinned Verilator. The [vector generator](../../tools/vos/bmc_vectors.py)
uses the [smoke plan](../../tools/vos/bmc.py#MODELS_OWED) to assemble
every replacement instruction on each operand pair. It checks the ordered
retired words, source values and single untagged destination write before
passing Sail's register results to the [bench](../../tools/rvfi-harness/vos_bmc_rvfi_tb.sv).
The operands cover signed extremes, a zero low word with nonzero high bits
and every byte selector at every lane.

The [RVFI checker](../../tools/rvfi-harness/vos_bmc_rvfi.sv) decodes
the instruction independently. A selected retirement must agree on both
source registers, the destination and its integer write, advance the PC by
four and have empty memory masks. An exception on a selected word fails
even if the port drops valid. The bench exercises each failure, every
register tuple at zero operands and all opcode and function field combinations
at fixed register indices. It checks that each expected encoding is selected
and that the number of selected encodings matches the plan.

The report under the lane's `rvfi-harness/bmc-models` directory binds
the simulator, profile, sources, ELF, normalized trace and vector bytes.
This comparison uses a simulated port. The formal wrapper still needs
the live core signals, register history, ordering, per-instruction covers
and bounded assertions under the [smoke predicate](#7-the-bounded-model-checking-smoke).

Use `rtl scalar-run --integer --models` for the second comparison. The
staged core runs the bit-manipulation corpus member and the same generated
instruction population in smaller programs to fit the bench's cycle limit.
Each program has its own reset, exit and complete version-2 frame comparison
against Sail. Match the ordered vector digest, simulator and profile between
the two reports. The [decoder controls](../../tools/cheri-equiv/vos_scalar_units_tb.sv)
in `rtl scalarcheck` require illegal instructions for `clmulr`, `aes64es` and
`sha256sum0` while varying one register over its full range. These checks
exercise F-471's exclusions alongside the retained operations.

### Formal front-end candidate

The integrated Yosys `read_slang` front end passes the
[standalone fixture](../../tools/rvfi-harness/vos_bmc_frontend.sv) on
Linux ARM64. Verify the [selected archive](../../THIRD-PARTY.md#formal-front-end-candidate)
outside the checkout, extract it there and run
`python tools/run.py testrig bmc-frontend --yosys /path/to/oss-cad-suite/libexec/yosys`.
Supply the guest path to the executable. The driver refuses the shell
wrapper and other binaries before launch.

The [formal script](../../tools/rvfi-harness/bmc_frontend.ys) requires
one assertion, assumption and cover after lowering. In a separate copy
of the design it constrains the lowered cover, proves that it demands the
intended event and requires a witness. The original design checks the
[replacement arithmetic](../../tools/rvfi-harness/vos_bmc_m_results.sv)
on signed division with a negative dividend and on word remainders with
a nonzero divisor whose low word is zero. The assertion must hold with
valid input. Flipping one result bit and separately removing the validity
assumption must each produce a counterexample. A tool error fails the trial.

For R2, read the curated core and wrapper without suppressing assertions or
accepting unexplained black boxes. Inspect retained assertion, assumption and cover
cells; exercise a satisfiable cover and a deliberately failing safety property.
Compare the signed arithmetic edge cases above through the formal front end and
Verilator. Record unsupported constructs and stop before a speculative parser port.
Run the bounded smoke at its declared scope; complete gate suites and comparative
benchmarks remain CI-only.

The fixture exercises combinational properties. Core elaboration, clocked
properties, the bounded smoke and RTL-to-Sail refinement remain open.
Price any avoided compatibility work only after the actual core passes.

## 8. The revocation join

[Q22a's qualification](revocation-qualification.md) supplies a bounded host model of revocation completion and reuse, and hands R2 the multi-hart, proxy and device paths. R-08-006's acceptance names the cases: retain a capability in a register across publication, spill and restore it, retain an interior-base capability, revoke a loan in progress, delay a proxy acknowledgement and leave a device transfer in flight, and none may report containment before its postcondition holds. The join is the harness input that lets those cases be decided on the RTL.

**Inputs.**

| Input | Owner | Form |
| --- | --- | --- |
| Holder and base inventory, affected bases, cores, proxies, swept locations | the admitted composition, in the shape of `revocation.Composition` | emitted per composition; the host fixture is not it |
| Schedule ledger: publication, barrier, cancellation, proxy notification and acknowledgement, device and sweep jobs | the admitted composition, in the shape of `revocation.Budget` | the declared failure bound is `Budget.bounds`' acknowledgement-failure decision |
| One retirement frame per hart | this harness | publication and sweep appear as writes to the revocation sidecar and `creclaim` retirements; core cleanup as register writes |
| Device completion events | the tag-carrying fabric's window registers (R-15-208, R-15-208a) | issue stopped, accepted writes landed, window closed, per delegated window |
| The kernel's own completion, failure and reuse reports | M4.4's kernel | writes to addresses the composition declares |

**Predicate.** Replaying the observed events in order through `revocation.py`'s transitions, a completion the kernel reports while `completion_errors` is nonempty fails; a missing acknowledgement or an outstanding device transfer must produce the kernel's failure report within the declared bound and never a completion; and a reuse the kernel reports while `reuse_errors` is nonempty fails. The bounded host model supplies no RTL completion evidence and is not a substitute for any input above.

**Instrumentation and its work owners.** Section 4.1's frame and current scalar
probes belong to the initial R2 attachment, priced in
[R2's checklist cell](../../PLAN.md#rtl-track).
They do not wait on the revocation join. The remaining instrumentation is a
separate proposal:

| Addition | What it carries | Proposal |
| --- | --- | --- |
| A device-completion monitor on the tag-carrying fabric | R-15-208a's boundary events per window | 4 to 6 h once R1c-ii binds the fabric |
| The join checker over `revocation.py` | the replay and the three decisions above, and R-08-006's cases driven as images | 4 to 6 h, with the images M4.4's |

This remaining 8 to 12 h proposal is outside R2's cell and waits on M4.4's
kernel, R1c-ii's fabric and a reviewed multi-hart composition. The split assigns
the observation work once; it claims no estimate saving or accepted evidence.
R2 still owes the complete revocation join; early scalar acceptance does not
complete that duty.

## 9. Running it

| Command | Lane | What it decides |
| --- | --- | --- |
| `python tools/run.py testrig adapt FRAME TRACE` | either | one frame against one golden trace: refused, divergent, incomplete or complete |
| `python tools/run.py testrig carry --frame-version 2` | guest | the full frame round trip over digest-checked golden traces and detection of sampled continuation-field changes |
| `python tools/run.py testrig carry` | guest | the version-1 frame's carrying capacity and seeded single-field detections over the corpus's golden traces |
| `python tools/run.py testrig framesim --controls --corpus` | guest | that both SystemVerilog writers' fixture frames decode field for field, that compiled assertions stay enabled under locked runtime controls, that the seeded writer mutants are detected, and that every member `carry` holds whole comes back whole through the version-1 writer |
| `python tools/run.py testrig bmc` | either | print the smoke plan and check instruction scope. Add `--udb-wheel PATH` for the [RV64 encoding check](encoding-validation.md#standard-rv64-controls) |
| `python tools/run.py testrig bmc-frontend --yosys PATH` | guest | run the [formal front-end fixture](#formal-front-end-candidate) on Linux ARM64 |
| `python tools/run.py test --only rtltrace` | either | the protocol refusals, the projection, the seeds, `carry`'s totals and their scopes, the writer mutants' anchors, the stimulus layout against its bench and this document's field table against the decoder |

**Every producer above is a fixture or the golden model.** `framesim`'s driver is a bench fed from stimulus files and `carry`'s producer is the golden trace re-encoded; they establish the adapter's handling of the protocol and of real record shapes, and the round trip of the authored format package's register form over the values they drive. The co-simulation gate's evidence is a frame the core wrote.

Guest CI's RTL lane runs `testrig framesim --controls` without the corpus or a
model-build dependency. Its assertion-policy fixture includes a passing assertion,
a failing assertion after an RTL disable attempt under the runtime lock, and the
same disable attempt without the lock. A compilation failure supplies no detection.
The reporter retains this command's outcome and native diagnostics. These controls
qualify the fixture's assertion policy, with the real-core attachment still owed.

## 10. What is owed

- Extend the [live scalar bench](../hardware/core-port-contract.md#live-scalar-execution)
  to the remaining corpus and device paths. Complete the [port obligations](#3-what-the-imported-port-states-and-what-the-harness-must-supply)
  and [version-2 observation boundary](#41-the-selected-observation-boundary),
  including trap and control effects.
- The declared member scope of section 5, and a disposition for the three classes it excludes.
- The [smoke inputs](#7-the-bounded-model-checking-smoke), formal integration
  of the replacement models and calibration of the first run's depths.
- The revocation join of section 8, with its instrumentation priced there and its joins with M4.4 and R1c-ii.

### Extended version-2 frame writer and R3 offline comparator

[vos_rvfi_frame_v2_ext.sv](../../tools/rvfi-harness/vos_rvfi_frame_v2_ext.sv)
extends `MaxEffects` to 64 (preserving
[vos_rvfi_frame_v2.sv](../../tools/rvfi-harness/vos_rvfi_frame_v2.sv) intact)
so 32-register `cclear`, multi-beat `cbo.zero`, and complete capability-fault
trap retirements (`mepc`/`mcause`/`mtval`/`T`) serialize together with UART TX
(`U`) and HTIF `tohost` (`H`) records.
[rtl_r2_r3_cosim.py](../../tools/vos/rtl_r2_r3_cosim.py) executes the extended
writer, five compiled writer/bench mutation controls, and
`vos_bmc_m_results.sv`/`vos_bmc_bit_results.sv` F-470 checks against independent
Python oracles under pinned Verilator 5.054.
[r3_boot_compare.py](../../tools/vos/r3_boot_compare.py) verifies ELF segment
readback and compares `BootDigest` fields against an independent Sail
expectation (`curated_core_attached: false` until R1b/R1c-ii attach the curated
core and Yosys runs the formal BMC smoke).
