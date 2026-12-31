# Scalar core port contract

This contract fixes the interfaces the curated scalar core presents to the SoC
top R1c-ii authors: the shared widths, the exception record, the top-level core
ports and the memory-request boundary the flat-SRAM replacement stands at. It is
a review of the imported CHERI-CVA6 top at `0c7b3adf` under the curated
configuration and the [scalar staging contract](scalar-width-transform-contract.md),
and it binds the parts of that boundary this repository has decided. It claims
no functional correctness of the core behind the ports. The
[register checkpoint](scalar-width-transform-contract.md#register-and-control-transfer-checkpoint)
checks selected functional units separately. [Live scalar execution](#live-scalar-execution)
checks selected paths from reset through retirement.

## Widths

Every width below is derived, not restated: the configuration package
[`vos_c_class_config_pkg.sv`](../../rtl/vos_c_class_config_pkg.sv), the imported
`build_config_pkg.sv` as staged, and the format packages
[`vos_cheri_pkg.sv`](../../rtl/vos_cheri_pkg.sv) and
[`vos_cva6_cheri_pkg.sv`](../../rtl/vos_cva6_cheri_pkg.sv) own them, and the
width check measures the register, PCC and memory widths.

| Name | Bits | Owner and meaning |
| --- | --- | --- |
| `XLEN`, `VLEN` | 64 | Configuration record; integer and virtual-address width |
| `CLEN` | 64 | `cva6_cheri_pkg::CLEN`; the memory word, one capability granule |
| `CTLEN` | 65 | `cva6_cheri_pkg::CTLEN`; the memory form `{tag, bits}` |
| `REGLEN`, `PCLEN` | 68 | `$bits(cap_reg_t)`; the decoded capability record, register and PCC |
| `CLEN_ALIGN_BYTES` | 3 | `$clog2(CLEN/8)`; the byte-offset bits within a granule |
| `PLEN` | 56 | Imported build rule for a 64-bit core |
| `GPLEN` | 41 | Imported build rule; carried by `tval2`, which no cause here writes |
| Capability address | 36 | `CapAddrWidth`; an address above 2^36 is never inside a capability's bounds |
| AXI address, data, ID, user | 64, 64, 4, 1 | Configuration record |

A register holds the decoded record. Its integer reading is the memory form
`reg_to_int` and its address reading is `cap_addr_bits`; neither is a slice of
the record's low bits, whose upper 28 are decoded metadata. Any port declared
`PCLEN` or `REGLEN` wide therefore carries a decoded capability, and a consumer
takes its address or integer through those functions.

## Exception record

The imported `exception_t` is `{cause, tval, tval2, tinst, gva, valid}` at
`XLEN`, `XLEN`, `GPLEN`, 32, 1 and 1 bits. A capability violation writes
`cause = CAP_EXCEPTION = 28`, `tval = capex_tval(code, regnum)` and `tval2 = 0`:
the eleven-bit payload is the five-bit cause code of `cap_causes.sail` below the
six-bit register index, zero-extended, with `PCC_IDX = 0b100000` naming the
program counter. The generated region of the adapter owns the codes, the index
width and the packing (K-104). `gva` is zero, the hypervisor extension being
off. Every other cause is the base ISA's, reported by the imported pipeline.

## Top-level ports

| Port | Width | Direction | What the top drives or reads |
| --- | --- | --- | --- |
| `clk_i`, `rst_ni` | 1 | in | Core clock and active-low asynchronous reset |
| `boot_addr_i` | `PCLEN` | in | The code root with its address set to the reset vector, `set_cap_addr_checked(RootCodeCap, reset_vector)` |
| `hart_id_i` | `XLEN` | in | The hart's index in the composition |
| `irq_i` | 2 | in | Tied low |
| `ipi_i` | 1 | in | Tied low |
| `time_irq_i` | 1 | in | The slot-boundary timer's pending line, `MTIP` |
| `debug_req_i` | 1 | in | Tied low |
| `rvfi_probes_o` | probe record | out | Read by the trace adapter, never by the SoC's function |
| `cvxif_req_o`, `cvxif_resp_i` | record | out, in | Response tied to zero; `CvxifEn` is off |
| `noc_req_o`, `noc_resp_i` | AXI4 with atomic operations | out, in | The memory side below |

**Reset authority.** The top supplies the boot address in the imported
`PCLEN` port. The frontend takes its cursor through `cap_addr_bits`. The
composition and measured-boot handoff determine that address (R-09-006).
The staged core independently resets `pcc_q`, `mtvec_q` and `mepc_q` to the
code root at zero and grants the [model's reset authorities](../../model/model/postlude/step_ext.sail#ext_reset)
to the register file. No boot-address reload changes the trap vector.

**One asynchronous input is live.** The slot-boundary timer is the core's only
asynchronous trap (R-15-066a, R-17-018), so the external and software interrupt
inputs are tied low and the top offers no platform interrupt controller to the
core. `SoftwareInterruptEn` is off in the configuration record. The debug module
is not imported and `DebugEn` is off, so the debug request is tied low.

## Memory side

At the core's boundary the memory side is AXI4 with the atomic-operation
extension (`NOC_TYPE_AXI4_ATOP`): 64-bit address and data, four-bit IDs and one
user bit. The AW and AR user fields are driven zero; the W and R user bit of each
64-bit beat is the capability tag of that beat's granule. At the collapsed
granule one beat carries exactly one capability and one tag (delta [§2.4](rtl-reparameterization-delta.md#24-the-tag-plane-and-the-bus-user-bits)). The
tag controller or the top's memory holds the tag beside the word; nothing on this
port carries a tag for a partial word.

## Memory-request boundary inside the core

The load/store unit and the frontend reach memory through the cache subsystem's
ports. The trial substitutes the flat-SRAM adapter at that same boundary.
The imported `wt_cache_subsystem` ports are:

| Port | What it carries at the curated configuration |
| --- | --- |
| `icache_areq_i`, `icache_areq_o` | Fetch address translation; the MMU is absent, so the physical address is the virtual one |
| `icache_dreq_i`, `icache_dreq_o` | Fetch data requests and responses with their fetch exceptions |
| `icache_en_i`, `icache_flush_i` | Cache enable and flush, which a cacheless replacement accepts and completes |
| `dcache_req_ports_i/o[4]` | Four data request ports: 0 the page-table walker, tied off; 1 the load unit; 2 the accelerator, inactive; 3 the store buffer, which wins it from the accelerator |
| `dcache_amo_req_i`, `dcache_amo_resp_o` | Atomic requests from the commit stage; no instruction issues one while `RVA` is off |
| `dcache_enable_i`, `dcache_flush_i`, `dcache_flush_ack_o` | Enable, flush and its single-cycle acknowledge |
| `wbuffer_empty_o`, `wbuffer_not_ni_o` | Write buffer drained, which the top level's no-store-pending signal ANDs in for the commit side; and no non-idempotent write pending, which the load unit waits on before a non-idempotent load |
| `noc_req_o`, `noc_resp_i` | The AXI side above |
| `inval_addr_i`, `inval_valid_i`, `inval_ready_o` | Coherence invalidations, unused here |

A data request port carries `dcache_req_i_t` in and `dcache_req_o_t` out. At
this width `data_wdata` and `data_rdata` are one 64-bit granule and `data_be` its
eight byte enables. `address_index` is sent first and `address_tag` follows with
`tag_valid` once the address is known; that tag is the address's upper part and
not a capability tag. The capability tag rides `data_wuser` on a store and
`data_ruser` on a load response: a capability store carries the stored value's
tag, every other store carries zero, and a store whose enables do not cover the
whole granule writes the tag clear, so a partial store cannot leave a capability
standing. A load may carry `strip_tag`, which the response echoes as
`data_strip_tag`, and the load unit then delivers the value untagged. `kill_req`
cancels a load between its two phases, and `data_gnt`, `data_rvalid` and
`data_rid` sequence the transaction.

## Standalone scalar SRAM path

R1b's first data-port test uses one bounded, codeword-aligned window of the
[composition](../../model/config/verifiedos.json). Generate the memory class
beside each region's PMA bits. Refuse an absent, ambiguous or incompatible
class. The window must fit wholly within a first-class read/write region.
The FIFO represents addresses only as codeword offsets inside this window.
Device and second-class transfers require their own ordered, unbuffered path
under R-15-015b. They must never alias a local row, even with matching low bits.

Drive the [data request boundary](#memory-request-boundary-inside-the-core)
one operation at a time in program order, with the caller supplying the
authorization decision. A store arrives with a complete physical address,
aligned lane data and strobes. A load grants the index and ID first and waits
for the high address and authorization or a kill. Kill beats a concurrent
high address and produces no response. A bad address, denied access, misaligned
size or inconsistent store lanes must return an error without disclosing data
or modifying memory. A drain blocks new grants and waits for accepted work.

**Acceptance.** Run `python tools/run.py rtl sramcheck` on the standalone
SystemVerilog path and its Verilator testbench. Compare the delivered granule
with a separate byte-addressed model updated at each accepted store. Observe
the ordered SRAM writes independently. Require consecutive same-codeword
stores to coalesce in program order while buffered, younger writes to win
per byte even across multiple pending entries, and the most recent store to
each touched granule to determine its tag. Only a complete tagged store sets
one. Check full and simultaneous dequeue/enqueue, stalled and released
drains, killed and denied requests, window edges, non-SRAM and high aliases,
every legal scalar size and lane, and cold reset.

Check memory and forwarded data through the same
[mapped revocation filter](platform-device-contracts.md#mapped-revocation-and-load-filter).
Retain the raw response before stripping for the
[independent observation](../assurance/rtl-cosimulation-harness.md#first-capability-comparison).
Test restricted and unrestricted loads, bitmap publication and clearance,
and adjacent granules. Cold reset starts a fresh standalone memory instance.
This test ends before load transitivity, register writeback and retirement.
It does not establish system TSO, the pending-load scoreboard, ECC, physical
service or fence timing, or the imported cache substitution.

### Data-port implementation

The [scalar port](../../rtl/vos_sram_path.sv) grants an ordered request on
`data_gnt_o`. A store reports any refusal with that grant. The port latches
the load index, size and ID on grant, taking authorization and tag stripping
with the eventual upper address. An uncanceled load returns a single
`data_rvalid_o` pulse with its ID, status and granule. The raw outputs show
the pre-filter data and tag on that same pulse. A valid load of less than a
granule always strips the tag. The caller owns the prior authority check
and subword extraction.

The [FIFO](../../rtl/vos_sram_fifo.sv) takes one nonempty head on a granted
`slot_i` edge. The departing codeword remains available for forwarding on
that edge. A simultaneous store can merge into a surviving tail or take the
free position. Load grants and drains end a coalescing run. A drain holds
off grants through the last load response and store issue. Here, issue and
local SRAM update share an edge. The [Verilator bench](../../tools/cheri-equiv/vos_sram_tb.sv)
also drives the bitmap via the [device port](../../rtl/vos_device_port.sv),
independently of the SRAM issue grant. This exercises the shared lookup
with data still in the FIFO. A real same-hart bitmap store needs the
ordered device path and prior drain.

## Cache-free core elaboration trial

R1b owns a separate curated elaboration at the memory-request boundary
above. Substitute an authored adapter for the write-through subsystem in
the staged scalar core. Keep the stock comparison unchanged. Use canonical
aligned 32-bit fetch only for this trial. The adapter connects the frontend,
load and committed store ports to the [ordered scalar bus](platform-device-contracts.md#ordered-scalar-bus)
protocol with at most one outstanding transaction. Store completion requires
a successful write response. A canceled split load releases its core ID
without sending a bus request. A canceled fetch already offered on AXI must
drain without delivery. Keep address and data stable under backpressure.

Require the focused Verilator bench to check both fetch lanes, fetch
redirect, separate address and write handshakes, aligned and partial tags,
split address and load ID, permission stripping, kill, flush acknowledgment
and refusal on an error response. Check the
[data access faults](#data-access-faults) separately from malformed replies
and late failures of retired stores. An instruction error returns a fetch
exception. Require complete staged core
elaboration with the replacement present and the imported instruction,
data and write-buffer modules absent. Record the cell and variable counts.

The trial does not change the synthesis selection. It checks interface
feasibility. The separate live comparison checks pipeline delivery. Actual authority
signals, scheduled SRAM service, store ordering through the fabric,
encoded fetch, timing, retirement and the production absence audit retain
their own acceptance requirements.

### Joined trial evidence

At `2d42a923d`, the [staged scalar decoder](scalar-width-transform-contract.md#canonical-capability-decode)
and [adapter](../../rtl/wt_cache_subsystem.sv) elaborated together under
Verilator 5.054 with `cva6-cheri` at `0c7b3adf` and Mocha at `61821593`.
`python tools/run.py rtl flatcheck` used the same guarded scalar edits as
the [curated arm](scalar-width-transform-contract.md#acceptance-evidence).
The adapter replaces the write-through subsystem under its original
module name. No other displaced cache module or checked array kind
remained. The inventory changed from 52 module kinds, 275 cells and
4,608 declared variables to 38 kinds, 109 cells and 3,167 variables.
These counts describe the elaborated core before synthesis.

The log contained 163 warnings, including 54 `WIDTHEXPAND`, 24
`WIDTHTRUNC`, 77 `SELRANGE`, 5 `UNSIGNED`, 2 `CMPCONST` and one
`ASCRANGE`. No width finding reached authored RTL or changed staged
lines. The [adapter bench](../../tools/cheri-equiv/vos_flat_port_tb.sv)
passed 106 checks including a simultaneous unsupported request and load.
The bench supplies its own AXI responses.

## Live scalar execution

With both pins populated, `python tools/run.py rtl scalar-run` builds the
[staged core and scalar SoC top](../../tools/cheri-equiv/vos_scalar_core_tb.sv)
under Verilator and runs the [first capability comparison](../assurance/rtl-cosimulation-harness.md#first-capability-comparison).
The [driver](../../tools/vos/rtl_execution.py) reassembles each ELF and
checks source, image and trace identity against the retained Sail campaign.
[Scalar observer after the WFI trace correction](../implementation/retained-evidence/r2-capability-observer-wfi-20261228/manifest.json), SHA256 `0423857b82ccb8ed82d009ecdcba2c53b2903609896a5889bcc82f4accbc4354`.
The focused Sail replay reproduced the tagged, filtered and adjacent-granule
traces byte for byte. It ran the synthetic observer controls without executing RTL.

With a built Sail simulator, select any combination of these comparisons.

* `--client` checks [the compiled client](../assurance/rtl-cosimulation-harness.md#52-compiled-client-and-terminal-writes)
  through its final terminal reply and exit.
* `--boot-fixture` uses the [live scalar loader](fpga-bring-up.md#live-scalar-loader)
  to verify the composed fixture's physical image before releasing the core.
* `--integer` runs [base integer](../../corpus/base-integer.s),
  [multiply and divide](../../corpus/mul-div.s) and
  [bit manipulation](../../corpus/bitmanip.s) against manifest-checked Sail runs.
* `--memory` runs [base memory](../../corpus/base-memory.s) and a bounded
  [revocation](../../corpus/cap-revoke.s) program on both service patterns.
  The driver checks the full originals against the Sail manifest first.
  It assembles the first eight revocation phases with an extra store of
  the interior cursor after publication, clears the bitmap and exits.
  Sail runs that same derived ELF to supply the retirement reference.
  Repeat it across the [scheduled grants and store controls](#scheduled-stores-and-platform-devices).
  Check [scalar fence retirement](#scalar-fence-retirement) on the full
  memory-model member and a tagged store and load program.
* `--devices` compares reads of the DTB reservation, UART traffic and
  block transfers with Sail and checks the [physical effects](#scheduled-stores-and-platform-devices).
* `--models` runs the operands from the
  [replacement instruction checks](../assurance/rtl-cosimulation-harness.md#replacement-instruction-checks)
  on the live core. Compare the vector digest with the independent
  `python tools/run.py testrig bmc-models` report.
* `--prediction` checks the [static prediction path](#static-prediction) and
  compares a generated program with live Sail.
* `--traps` compares [synchronous traps](#synchronous-traps),
  [machine trap capabilities](#machine-trap-capabilities),
  [data access faults](#data-access-faults), the handler and return path
  with live Sail.
* `--capabilities` runs [cap-inspect](../../corpus/cap-inspect.s),
  [cap-derive](../../corpus/cap-derive.s), [cap-control](../../corpus/cap-control.s)
  and [cap-select](../../corpus/cap-select.s) against their Sail manifest.
  The final return in the bounded callee falls at the end of the executable.
  Its discarded fall-through reads the first untouched zero word of
  [reset SRAM](../../rtl/vos_sram_path.sv). It must not retire.
  The derivation and control frames matched at 210 and 120 records respectively.
  [PCC reads through capability derivation and control](../implementation/retained-evidence/r1b-pcc-read-20261227/manifest.json), SHA256 `9cf675702b4ec729d73cfd6dfeda33b4945982f17257d5e6525f827a56f79f37`.

For a focused development comparison, pass `--focused-build DIR` with the
output of `python tools/run.py model simulator --out DIR`. Add
`--build-source CHECKOUT` for a build shared across lanes. The driver
validates the receipt, native inputs, executable and agreement with this
checkout's model and profile before and after execution. This comparison
supplies no bundled model test verdict.

An AXI loader installs the ELF segments with the core in reset. The bench
checks the actual reset grants and starts canonical 32-bit fetch at the ELF
entry. Fetch responses must match the success path, including the predicted
fall-through before a taken forward branch. The driver checks the extra
word against the executable and accepts an instruction-queue replay only
at the same address with the same data. The halt loop can run while the
exit store drains.

At commit the version-2 writer records the PC, resolved control-flow target
or sequential successor, instruction and ordered effects. Each committed
store comes from the head of the speculative store queue as it becomes
committed. The driver separately checks the bus write, tag and successful
reply. Exit requires the untagged success value in drained SRAM at `tohost`.
The bench checks the data source, byte lanes, raw response and tag for
each load. It reads the encoded destination in the register file after its
write edge, independently of the write probe. The driver compares the
post-write value with Sail, including sign extension on narrow loads.
The delayed service pattern drains older stores before a device grant.
The driver checks ordered bitmap accesses, including the actual write
strobes and readback data at the
[mapped revocation filter](platform-device-contracts.md#mapped-revocation-and-load-filter).

At `441384686` on 2026-12-23, Verilator 5.054 matched both integer
members and the tagged, restricted and adjacent-granule programs through
exit. Each capability program ran with immediate store service and again
with service withheld until exit retirement to force forwarding. Both
restricted loads read tagged data and delivered clear tags on each path.
At retirements 15 and 17 on each path, flipping the probe tag alone and
forcing the live commit data tag separately produced the expected distinct
diagnoses. All eight controls reached HTIF success. The report retains the
frames, bus events, raw samples, verdicts and input identities.
[Live scalar retirement and independent tag observations](../implementation/retained-evidence/r2-live-scalar-20261223/manifest.json), SHA256 `bb8900e1e5222ed8777ee10f18bea458f82e27d1d2733cf2e941a3996f62397b`.

At `49c2a2b8e` on 2026-12-23, `rtl scalar-run --memory --integer --models`
under Verilator 5.054 matched all three integer members and repeated
the capability comparisons and controls. On each service pattern the
base memory program matched 198 records with 13 loads and the derived
revocation program matched 204 records with nine loads. The bitmap
read back the published bit and then zero. At retirement 44 the revoked
cursor arrived tagged from SRAM and lost its tag before writeback.
Clearing the bit restored tagged delivery at retirement 52. With the bit
set again the interior cursor lost its tag at retirement 61 on both the
SRAM and forwarding paths. The out-of-interval root retained its tag.
The live core and the separate RVFI checks each matched 4,905 Sail
writebacks with the same vector digest.
[Scalar memory, bit manipulation and replacement instruction comparisons](../implementation/retained-evidence/r2-memory-models-20261223/manifest.json), SHA256 `eea17da804d0471d88c93c82fb061477f0c1b1fde3e4fd1e6300f701f4855d6c`.

This checkpoint covers successful first-class SRAM and bitmap accesses. The core
performs permission checks and the adapter applies the load's strip bit.
The bench ties the additional fabric authority and ordinary-access inputs
high and its strip input low except in the explicit denial control.
Only the timer program enables comparator events. Unexpected bus errors fail the run.
The two service patterns exercise data paths without establishing timing.

### Synchronous traps

The [driver](../../tools/vos/rtl_execution.py#_trap_source) first checks
the [original program](../../corpus/cap-trap.s) against its Sail manifest.
The live variant installs the handler through the integer view of the
reset code grant and reads `mstatus` at handler entry and after each
`mret`. It exercises bounds, tag, store, capability-store, seal and
execute faults, a misaligned capability load, an unallocated CSR and a
noncanonical word. Only the exit store may reach the data bus.

The bench samples the original instruction on the decoder's input
handshake. It checks the PC again at scoreboard allocation and binds
the word to the allocated entry. This preserves the instruction even
when decoding `ecall` has already cleared the trap value. It records the saved
capability, architectural status, cause, trap value, saved PC and trap
event, and checks CSR state across the write edge. The vector must name
the first handler instruction. Each return must resume four bytes past
the fault. The fetch comparison includes the discarded sequential word
and the repeated fetch of `mret` after writing `mepc`.

Verilator 5.054 matched all 396 Sail records over 189 retirements,
including nine handler entries and returns.
[Synchronous scalar trap and return comparison](../implementation/retained-evidence/r1b-traps-20261227/manifest.json), SHA256 `fd2f0301d66b087dc00064880edc1c0eb5e1749df2312b5371ac904187c635df`.

### Conditional moves and masked clear

Run `rtl scalar-run --capabilities` for the complete
[selection program](../../corpus/cap-select.s) and a
[register stress program](../../tools/vos/rtl_execution.py#_register_source).
The latter exercises aliases, immediate consumers, a sentry, a tagged
selector with cursor zero and a skipped clear on a taken branch. Each half
of the register file sees every one-hot mask, empty and full masks and both
alternating patterns. The [bench](../../tools/cheri-equiv/vos_scalar_core_tb.sv)
observes the actual write port and synchronous clear lines. It compares
all registers after the commit edge with the expected updates to the
previous values. Sail supplies the independent ordered effect stream,
including the absence of writes for untaken moves and empty masks.
[Decoder and issue behavior](scalar-width-transform-contract.md#canonical-capability-decode)

Verilator 5.054 matched 207 selection records and 837 stress records over
520 retirements. Timing qualification and the encoded fetch path stay open.
[Live scalar conditional move and masked clear comparison](../implementation/retained-evidence/r1b-select-20261229/manifest.json), SHA256 `40a813e7dc38467d386fd72ca26f57b2e6c1b97f4bf9f5b2c4f39ae1d5b6c3e5`.

### Machine CSR retirement

Run `rtl scalar-run --traps` against the C-class Sail configuration. Compare
the complete [conditional select and CSR program](../../corpus/zicond-csr.s)
with its corpus digest and the staged core. The
[machine CSR program](../../tools/vos/rtl_execution.py#_csr_source)
crosses all six register and immediate forms with zero and nonzero source
and destination fields. It exercises the integer views of the trap
capabilities, the timer registers, `misa`, `mstatus`, `mcause`, `mtval`
and the [model's integer scratch register](../../model/model/core/sys_regs.sail).
The [bench](../../tools/cheri-equiv/vos_scalar_core_tb.sv) checks the latched
bank after each commit and compares the ordered effects with Sail. A write
to `mepc` or `mtvec` updates the backing capability before delivering the
old cursor to the destination and reporting the final integer value.

The scalar bank exposes the composed C-class `misa.V` and four-state
`mstatus.VS`. Writing a dirty VS sets SD on the same update. The test
sets every other input bit while exercising each VS state. The separate
vector datapath and its changes to VS remain outside this elaboration.
[Configuration](../../rtl/vos_c_class_config_pkg.sv) ·
[Profile registers](isa-profile.md#51-present)

The [identifier program](../../tools/vos/rtl_execution.py#_identifier_source)
checks all five read-only identity registers on hart zero. A zero source
field turns set or clear into a read. A register containing zero still
requests a write. After the caller drops system-register authority,
[Sail's access order](../../model/model/extensions/Zicsr/zicsr_insts.sail)
requires an illegal instruction on each forbidden write and a PCC
permission fault on each otherwise legal read. Both ordinary accesses to
`mstatus` fault on PCC authority. Each trap resumes at the next word.

At `4f8088c86` on 2026-12-29, Verilator 5.054 matched Sail on all
three programs, including 42 refused instructions. The
[replay](../../tools/tests/test_rtl_execution.py#_csr_replay) rejects
altered effects and a matched pair of traces with the wrong fault priority.
[Live scalar machine CSR comparison](../implementation/retained-evidence/r1b-csr-20261229/manifest.json), SHA256 `9eea0ef540e9e0e20cf5584733bc2ea9b7048f20655c7ef23a808fb6d8816ba9`.

### Counter removal

The imported CSR bank advanced its cycle and retirement counters even
with `PerfCounterEn` clear. The decoder already rejected those addresses.
The [curated edits](../../tools/rtl-width-transforms.json) also remove
the counters, their control registers, event selectors, read and write
cases and privilege exceptions from the staged bank. The
[staging guard](../../tools/vos/rtl_width.py#transform) rejects the
former state and selector names while allowing the unused RVFI fields
tied to zero. [Profile exclusions](isa-profile.md#52-absent)

On the Verilator tree, `rtl flatcheck` requires exactly one instantiated
CSR bank, its interrupt registers and the tied-off inhibit port. The
[inventory](../../tools/vos/cli/rtl.py#_inventory) rejects the performance
counter module and declarations bearing the cycle, retirement, event,
counter or inhibit names in that bank. Renamed logic and the production
netlist still need an independent absence audit.

Under `rtl scalar-run --traps`, the
[counter program](../../tools/vos/rtl_execution.py#_counter_source)
attempts a read and a write at every slot in the machine and user
counter ranges, their high halves, the event selectors and their high
halves, and the enable and inhibit registers. The bench checks that the
performance interface remains zero. Require an illegal instruction at
each attempt, an unchanged integer destination, the handler's count
and a precise return. [Replay controls](../../tools/tests/test_rtl_execution.py#_counter_replay)
also check the word population independently of the assembler.

### Machine trap capabilities

The [staged decoder](scalar-width-transform-contract.md#canonical-capability-decode)
uses the single-entry CSR buffer for `cspecialrw` to MTCC, MTDC and MEPCC.
The [live bench](../../tools/cheri-equiv/vos_scalar_core_tb.sv) checks
the three reset grants, samples the old register value before the
special-register write and compares the latched state after commit.
MTDC starts null. The integer scratch CSR has separate storage.
[Architectural state](../../model/model/core/cap_regs.sail) ·
[Special-register semantics](../../model/model/extensions/CHERI/cheri_insts.sail)

Compare the original [trap program](../../corpus/cap-trap.s) through
return alongside the integer-view variant. The
[authority program](../../tools/vos/rtl_execution.py#_authority_source)
exchanges tagged and untagged values with MTDC, writes aligned and
misaligned saved capabilities to MEPCC and reads them back. An aligned
sentry must retain its tag. Moving the sealed cursor must clear it.
The handler has a bounded code grant aligned on write to MTCC.

The caller jumps indirectly to the next sequential address, dropping its
access-system-registers permission. Require the frontend to refetch the
same instruction after the authority change. Reading PCC still succeeds.
Both the read and swap of each trap capability must fault with its own
register index. The handler reads its current PCC,
the interrupted capability and the data grant on every entry. Require
the same complete frame as Sail through each return and the exit store.

At `cac38f4c2` on 2026-12-28, Verilator 5.054 matched the focused Sail
simulator on the authority program through six faults and returns
(314 records, 149 retirements). The original trap and inspection programs
matched their full frames (357 and 159 records). The integer-view,
data-fault and prediction comparisons passed on the same build.
[Replay controls](../../tools/tests/test_rtl_execution.py#_authority_replay)
detected a missing refetch and altered tags on writes and reads.
[Scalar trap capability and authority comparison](../implementation/retained-evidence/r1b-authority-20261228/manifest.json), SHA256 `865b4d26d6f6ef5486f13510148b9e629aabf6979b6acdb2e96f8479bcc50bce`.

### Static prediction

At the staged frontend, the bench supplies every displacement of each
conditional branch and direct jump. It checks the prediction enable and
target, including offsets that would fail alignment at execution. Every
source and destination pair for a zero-offset indirect jump must disable
prediction. This scan holds the core in reset. A forced taken history
entry must change the first zero-displacement branch.

The ordinary-fetch program repeats the same forward and backward branch
sites with opposite outcomes for each condition, then exercises a direct
call, a return and an indirect jump. The [observation check](../../tools/vos/rtl_execution.py#_prediction_events)
compares each accepted prediction to the encoded displacement and each
resolved target and redirect to the Sail path. Fetch checks include the
discarded word. The complete frame must still match through HTIF.
Verilator 5.054 passed 1,074,176 scan checks and detected the history
control. All 46 live predictions and resolutions matched across 112
retirements and 179 Sail records. The [absence audit](absence-contract.md#5-the-decision-rule-table-freeness)
still owns structural exclusion of mutable predictors.
[Scalar prediction and resolution](../implementation/retained-evidence/r1b-prediction-20261227/manifest.json), SHA256 `caea48a26ead72566ef140a4053fceeabb96f38b50af4e643a6f0278373d7753`.

### Scheduled stores and platform devices

The [scalar SoC top](../../rtl/vos_scalar_soc_top.sv) connects the staged
core to the ordered bus, mapped devices and immutable DTB image reader.
The [store classification](scalar-width-transform-contract.md#seam-2-decisions)
holds a mapped store at retirement while the bus drains older SRAM writes.
The bench checks the pending PC, store address and data, one acceptance
at the selected slave and successful write response before retirement.
Forcing the first bitmap store to retire early must fail. Denying it at
the fabric must produce a store access fault with no slave strobe, grant
or bitmap mutation. The bench checks the saved PC, cause and address and
requires the pending head to be flushed on the trap edge.

For scheduled revocation, grant SRAM write service once every 64 cycles
and vary the initial phase across the entire period. The
[observer](../../tools/vos/rtl_execution.py#_scheduled_paths) predicts
each physical issue from the admitted access times and Sail effects.
It checks the issue cycle, row, byte enables, data and tags, predicts
the source of each load including forwarding on the issue edge, and
requires an empty queue at each mapped access and exit. The workload
separates same-row writes with a read or a drain, so the observer can
check individual issues without modelling merges.

The [device program](../../tools/vos/rtl_execution.py#_device_program)
reads each word of the composed DTB reservation twice, by integer and
capability load. Both executions use the same compiled tree. Check every
word against the input including zero padding and require clear tags.
Check UART status around a four-byte write to the upper lane and one
transmitted byte against Sail's terminal log. Read block one, overwrite
block zero, flush and read it back. Check completion, error and payload
reads, each acknowledgment and the backend command, block and payload at
every commit. The bench uses an always-ready transmitter and an in-memory
medium that advances between device accesses. The comparison covers
completed operations and makes no timing or persistence claim.

At `6e7a7d0a2` on 2026-12-28, `rtl scalar-run --memory --devices --traps`
under Verilator 5.054 with a focused Sail build matched 204 records and
nine loads on every scheduled revocation run. Both bank and forwarding
paths occurred across the sweep. Both store controls behaved as required.
The device program matched 22,907 records, 4,125 loads, one transmitted
byte and four backend commits. The synchronous trap, base memory and
capability comparisons and eight tag controls also passed.
[Scheduled scalar stores and live platform devices](../implementation/retained-evidence/r1b-ordered-20261228/manifest.json), SHA256 `1197d343a17e3f1d497e06c3661be64f6550162cc5d76fa2f8aa39d849896e7a`.

### Data access faults

The [flat adapter](../../rtl/wt_cache_subsystem.sv) returns the latched
physical address in `fault_addr` with `data_fault` on a matched AXI slave
or decode error. The [file list](../../tools/vos/cli/rtl.py#_file_list)
selects this response with `VOS_FLAT_PORT`. The staged comparison with
the imported cache ties these fields low. The [staged core edits](../../tools/rtl-width-transforms.json)
deliver a failed load through its original load-buffer ID with zero data
and a clear tag. Only a live entry can raise the load access fault.
An unbuffered store still owns the retirement head. Its error raises a
store access fault without granting the store or retiring it. Both
faults use the original address for `mtval`.

The adapter checks the pending store's request, address, size, lanes,
data and tag again on the response. A changed store, wrong response ID,
missing final read beat or unexpected exclusive response stops the data
path until reset. The [scalar fail-stop](#scalar-fail-stop) also halts
commit on a failed buffered-store response.

The [access program](../../tools/vos/rtl_execution.py#_access_fault_source)
reads the UART transmit register, writes the status register and issues
an integer read, store and capability load just beyond the UART aperture.
The bus must return slave errors for the first pair and decode errors
without a device strobe for the other accesses. The handler checks each
cause and address, advances the saved PC and returns. The live comparison
checks the unchanged destination, each response and the entire trap and
return sequence against Sail.

At `d650465ec` on 2026-12-28, Verilator 5.054 passed 299 adapter checks
under `rtl flatcheck`. The staged flat core had 38 module kinds, 109 cells
and 3,208 declared variables. No imported cache arrays remained.
`rtl scalar-run --memory --devices --traps` matched 221 Sail records
over 108 retirements in the access program, including five traps and
returns. The denied bitmap store raised a store access fault and the
early retirement control failed as required. The successful device,
scheduled memory, synchronous trap and tag comparisons also passed.
[Live scalar data fault comparison](../implementation/retained-evidence/r1b-faults-20261228/manifest.json), SHA256 `11b22645e68dc5bb8470ed20577a675905045b15d4fb91de9a82c02c0be7267b`.

### Scalar fail-stop

The [fault guard](../../rtl/vos_scalar_fault_guard.sv) drives `fail_stop_o`
on the staged flat core. A failed AXI reply to a retired SRAM store
inhibits commit on the response edge. The adapter uses the latched
address and size for this decision. A wrong ID, missing last read beat
or exclusive response also stops the core, including on a discarded
fetch. A changed pending store latches a failure at the reply edge.
The adapter honors backpressure on a fetch already offered to AXI and
discards its result after a stop.

A successful trap entry sets one private bit. A retiring `mret` clears
it. A second synchronous fault while the bit is set raises the same
stop output and suppresses the second trap before vectoring or saving
state. The latch holds until reset. [Nested trap rule](../spec.md#r-15-073c)

The [live bench](../../tools/cheri-equiv/vos_scalar_core_tb.sv) denies
the first tagged SRAM store after retirement. Require a slave error,
no FIFO insertion, unchanged SRAM data and tag, and no grant or
attribution of that failure to another instruction. With `--traps`,
the [driver](../../tools/vos/rtl_execution.py#_stop_control) substitutes
the two illegal words from the trap workload in turn at the first
handler instruction. Check the first trap's saved capability, status,
cause, value, vector and scratch capability across the second fault.
Each stop must retain the integer and capability registers and suppress
retirement and visible writes for a complete service period. Check
the terminal frame against the corresponding prefix of the successful
Sail execution, including the final successor. Reset must release the latch.
Check the [scalar bus stop](platform-device-contracts.md#containing-scalar-bus-and-device-effects)
and [watchdog bite](platform-device-contracts.md#scalar-stop-delivery-to-the-root-of-trust)
separately. The core-only reset must leave both latched.

### Scalar boundary timer

The [ordered bus](../../rtl/vos_scalar_bus.sv) implements hart zero's
`mtimecmp` at CLINT offset `0x4000` and `mtime` at `0xbff8`. It waits for
the SRAM drain before accepting an ordinary authorized 64-bit transfer or an aligned 32-bit
half. Stores require exact byte lanes and a clear tag. A read samples the
selected lanes at service and holds the result through response stalls.
The local counter resets to zero. `TimerDivider` selects the number of
bus clocks per tick, defaulting to one. An accepted counter write takes
priority over a tick and preserves the divider phase and unselected lanes.
As in the [Sail device](../../model/model/sys/platform.sail), writing
`mtime` can expire a comparison but only writing `mtimecmp` can arm one.
Production composition still needs to restrict programming authority and
bind this clock to platform time.

Run `python tools/run.py rtl scalar-shim-check` with both pins populated.
The [shim test](../../tools/cheri-equiv/vos_scalar_shim_tb.sv) checks
both halves, refusal without mutation and response stalls. It tracks
elapsed cycles independently across carry into the high half. A pending
SRAM store must issue before the counter write. The test checks one pulse
per expired comparison, rearming, and expiry by counter write or by ticking
to the exact threshold.

Each comparator write arms one event against a local free-running
cycle count. The [flat core edits](../../tools/rtl-width-transforms.json)
latch that event in `mip.MTIP`. Reprogramming the comparator leaves an
outstanding event pending. The only set bit in `mie` is `MTIE`. Writes to
either CSR have no effect. The private trap bit defers delivery through
the handler, independent of `mstatus.MIE`. Timer entry consumes the
pending bit. [Timer rule](../spec.md#r-15-066a)

The [timer program](../../tools/vos/rtl_execution.py#_timer_source)
crosses clear and set `MIE` with all-zero and all-one `mie` writes.
For each pair it attempts to set `mip` and takes an illegal instruction
trap. The handler programs an expired threshold followed by a future
threshold, tries to clear `mip`, checks the pending bit and returns.
The [comparison](../../tools/vos/rtl_execution.py#_check_timer)
requires a timer entry immediately after each synchronous return and
a second return to the same PC. Check the actual word fetched there
even though the interrupt packet records a zero word. Both handlers,
each comparator store and every saved trap field must match Sail.

At `e1c901c7f` on 2026-12-29, `rtl scalar-run --traps --memory --devices`
under Verilator 5.054 matched 313 Sail timer records over 147 retirements.
Both nested faults and the denied buffered store stopped the core.
The device, scheduled memory, mapped store, synchronous fault and tag
controls also passed.
[Scalar fail-stop and deferred timer comparison](../implementation/retained-evidence/r1b-timer-20261229/manifest.json), SHA256 `8cad3d495023d9fc3d919f9fa2ab00892799664c1eb5f2c21a84cf0cfcbf199a`.

### Timer entry from ordinary execution and wait

The flat core waits for a direct store's reply before issuing its
successor. Issue checks both the current timer pulse and the latched
pending bit. An issued `wfi` stops fetch and younger issue, waits at the
head of the scoreboard until the timer is pending, then retires once.
The interrupt saves the following PC.

Run `rtl scalar-run --traps` on the pinned flat core and the same ELF
on Sail. With `mstatus.MIE` clear and then set, the
[wakeup program](../../tools/vos/rtl_execution.py#_wakeup_source)
writes an expired comparator in ordinary code, then arms a future
boundary and waits. The live bench divides the bus clock by 16, checks
each pulse against elapsed clocks and records wait, expiry, trap and
first handler retirement. The
[comparison](../../tools/vos/rtl_execution.py#_check_wakeup)
requires a single event per arm, a nonempty wait for each future
boundary and delivery before the interrupted word executes. Check
the interrupted capability, pending bit, vector, return and resumed
word's effect against Sail. Replay rejects missing, reordered or
repeated events and changed control transfers.

At `7575fdf1f` on 2026-12-29, Verilator 5.054 matched 172 Sail records.
Expiry in ordinary code preceded trap entry by one clock and first
handler retirement by 14 clocks in both runs. Expiry during `wfi`
preceded those same edges by 12 and 29 clocks with `MIE` clear and
by 13 and 30 clocks with `MIE` set. The deferred timer and both nested
trap controls also passed.
[Live scalar timer and wait comparison](../implementation/retained-evidence/r1b-wakeup-20261229/manifest.json), SHA256 `7b6f8c3d92081a9a5d59057638cba60dfb2e8b7bbbf97f84e91397ffcab269a5`.

These intervals cover timer wake with the fixture's grants. The
[access fault comparison](#timer-expiry-during-a-faulting-data-access)
measures delivery during stalled error replies.

### Scalar fence retirement

For R1b-iii and R2d, run the complete [memory-model member](../../corpus/memory-model.s)
on the flat scalar core and compare its canonical fetches, ordered retirement
effects, illegal instruction, return and drained exit with manifest-checked
Sail. Check [ordinary fences](../../model/model/extensions/I/base_insts.sail#fence_drains)
over every predecessor and successor pair. Ignore the ordinary register
fields, accept only the exact `fence.tso` and [temporal fence](../../model/model/extensions/platform/fence_t.sail)
words for those forms, and reject reserved neighbors.

Exercise delayed SRAM service with an older tagged store. Check that the
draining forms wait for both the core store path and the external FIFO,
that no younger load issues through a stalled fence, and that a no-op
allows forwarding. On replay, keep the drain markers interleaved with
the bus effects. Reject a drain marker moved across an older store reply
or a younger load. Count from the first valid fence at the commit head
through the retirement edge. Require `fence.t` to take exactly the
[C-class budget](../../model/config/verifiedos.json) with empty and occupied
queues. Withhold service past the deadline and require a latched stop
without retirement. Resume service and check [queue containment](platform-device-contracts.md#holding-the-scalar-write-queue-after-a-stop)
through a core-only reset. Detect an early completion and a missing drain.
These checks cover the development core. The production slot bound,
cross-hart ordering and flush-set refinement remain open.

### Timer entry behind an outstanding device store

The [live bench](../../tools/cheri-equiv/vos_scalar_core_tb.sv) holds
the AXI reply to the expiring store until the selected response phase.
Run `rtl scalar-run --traps` to sweep the local 64-clock period with
`mstatus.MIE` clear and set. The [program](../../tools/vos/rtl_execution.py#_wakeup_source)
first writes an expired comparator and then writes the counter to an
armed future threshold. Each setup write completes without added delay.

Require a single physical pulse on the clock after accepting the expiring
write. Its pending bit must survive every stall. The same store must
hold the retirement head until the first scheduled reply, and the timer
must interrupt the next instruction one clock later. The
[comparison](../../tools/vos/rtl_execution.py#_check_responses) matches
the entire architectural trace against Sail and checks the acceptance,
expiry, response, trap and first handler retirement clocks separately.
These delays cover only the testbench's successful timer writes.

At `9d9b808c2` on 2026-12-30, `rtl scalar-run --traps` under Verilator
5.054 matched 6,876 Sail records for the 380 rejected counter accesses.
Each of 64 reply phases matched the same 174 Sail records over 81
retirements. Across the 256 expirations, the longest waits from expiry
were 63 clocks to reply, 64 to trap entry and 77 to first handler
retirement. The deferred timer, wait and nested fault controls passed.
[Scalar counters and timer responses](../implementation/retained-evidence/r1b-responses-20261230/manifest.json), SHA256 `afa652b3a4e34c351ee33469e315c0132a828188766a73892b641119b1c0ca20`.

### Timer expiry during a faulting data access

For R1b-iii and R2d, run `rtl scalar-run --traps` with a pending UART
slave error or an unmapped data transfer. Cross both values of
`mstatus.MIE` with the [access faults](#data-access-faults). Hold each
read or write error through expiry of the programmed comparator. Deliver
the error on the expiry clock and at each subsequent delay below one
local service period. Keep the faulting operation at the head, reject
new ordinary issue on expiry and retain the pending bit through the
synchronous return. Check the failing address, unchanged destination,
saved PC, priority and precise resumption. Require timer entry before
the successor executes and one timer return to the same word.

Compare the complete architectural effects and instruction fetches
against Sail. Its clock advances by executor steps. Measure the physical
expiry, reply, synchronous entry and return, interrupt and first handler
retirement separately on RTL. The [residency bound](../spec.md#r-07-040)
still requires the installed executive, other outstanding operations
and the production schedule.

At `4e15fff58` on 2026-12-31, Verilator 5.054 matched 658 Sail records
over 314 retirements for each of 64 delays. The
[program](../../tools/vos/rtl_execution.py#_timer_fault_source) resets the
counter and arms a five-tick threshold before each access. Sail expires
during synchronous handling. On RTL the [bench](../../tools/cheri-equiv/vos_scalar_core_tb.sv)
holds the failing reply until the comparator fires, then delays delivery
by zero through 63 clocks. A direct store traps on the reply edge. A
load takes two more clocks, with the read channel blocking the fetch of
its successor before expiry. Across 640 faults, the longest delays from
expiry were 65 clocks to the fault, 173 to timer entry and 190 to first
timer handler retirement. Forcing the pending bit low during a stall
tripped the monitor. The [replay](../../tools/tests/test_rtl_execution.py#_timer_fault_replay)
checks both handlers, the saved enable bit and fault address and all
timing markers.
[Scalar fault and timer comparison](../implementation/retained-evidence/r1b-timer-faults-20261231/manifest.json), SHA256 `177f5c76d1ba009e2db54f6c7b668e0ee25dbfc956bd0996655e3277b8539927`.

## What stays owed at the boundary

The [staged core](scalar-width-transform-contract.md#acceptance-evidence)
uses the cursor for boot, commit, exception return, trap vector and data
addresses. Bind the platform time source and observe kernel `mtime` accesses.
Bound timer delivery across outstanding operations and service phases.
Cover die-wide fault containment, the remaining
CSRs and instructions, and static prediction under encoded fetch. Bind composition
authority, encoded fetch, the production scheduler in both classes and
the watchdog bite to installed reset and recovery. Cover the
remaining `cloadtags` and `cbo.zero` phase of the full program.
R1c-ii and the fabric own the AXI tag plane.
Whole-SoC elaboration needs these connections.
