# Platform device wrapper contracts

This contract defines the R1c-ii simulation interfaces for the UART, block
device, revocation bitmap, route and [mapped port](#mapped-device-port). Connecting that port
to the scalar core depends on R1b's memory path. Whole-SoC comparison and
production-device qualification remain open.

## Unclaimed IO and the attested device tree

After complete-access PMA validation, a declared aperture routes to its device.
An unclaimed IO access routes to the immutable attested-device-tree image only
when its entire interval lies from the composed `VosDtbAddress` up to the
composed boot-ROM base and it is an ordinary read. Other unclaimed IO accesses
return a decode error. The loader supplies the exact attested blob and zero
padding within that reserved interval before releasing the core; neither writes
nor fetches reach it. No missing device aliases RAM or a zero-returning slave.

The [Sail memory path](../../model/model/sys/mem.sail) checks the complete
IO request after PMA and alignment checks. It permits ordinary data reads
wholly inside either the DTB reservation or boot ROM, with a clear tag.
Crossing between the two fails. Device dispatch requires a complete aperture
hit. The emulator's fast paths require main memory, so an unclaimed IO
address cannot reach backing RAM or a diagnostic HTIF alias.

The [comparison](../../tools/vos/io_compare.py#run_sail) compiles the
simulator's tree with `dtc` and supplies the same bytes to the emulator and
the [scalar top](../../rtl/vos_scalar_soc_top.sv). A purecap program compares
each word against an independent copy in its data section and checks each
capability tag. Changing the blob's last byte must fail this program.
The RTL bench reads the full reservation through the ordered bus and checks
the returned data, tags and status against the padded file. Authenticated
loader delivery and boot through the attached core remain open.

## Common simulation slave boundary

Requests carry an aperture-relative 64-bit offset, complete byte width, ordinary
access flag, direction and 64-bit data. Capability/PMA checks precede this
boundary. A valid request receives a combinational response and commits at the
next rising edge; holding valid over several edges makes several requests.
A request with an invalid width, alignment, kind or direction, or a reserved
offset, returns an error and leaves slave state unchanged. Error reads return
zero. Every response has a clear tag. Slaves have no DMA or interrupt output.

Reset is synchronous and wins over all requests and progress. The block-device
harness orders bus requests and explicit step events separately; a coincident
request and step is refused while the step proceeds. UART ready/valid handshakes
may occur alongside a bus request, with admission decided from the pre-edge queue
state. Harness backend inputs are not guest-accessible registers.

## UART character wrapper

The register-layout owner is Mocha revision
`059035e27d68898b460ed96a055d5c7176648e83`,
`hw/vendor/lowrisc_ip/ip/uart/rtl/uart_reg_pkg.sv`, with status bit meaning from
the adjacent `data/uart.hjson`. Its own SPDX declaration and
`LICENSES/Apache-2.0.txt` were read at that revision on 2026-12-24. The selected
offsets are
`UART_STATUS_OFFSET`, `UART_RDATA_OFFSET`, and `UART_WDATA_OFFSET`; the generator
reads them from that file rather than assigning new locations. The generated
package records the owner revision it was emitted at: `rtl devicescheck` holds it
against the populated checkout, and K-88 holds it against the gitlink.
K-88 also checks the [Sail constants](../../model/model/sys/uart_regs.sail)
against the generated package.

The wrapper supplies a bounded, polled character transport: one byte of RX
buffering and one byte of TX buffering, with external ready/valid byte channels.
It accepts aligned four-byte ordinary accesses. STATUS is read-only; RDATA is
read-only and consumes a buffered byte; WDATA is write-only and stages its low
byte. Empty reads and full writes fault without a queue effect. Other offsets
fault. STATUS uses the owner's TXFULL, RXFULL, TXEMPTY, TXIDLE, RXIDLE and
RXEMPTY positions. At this character boundary TXIDLE means the pending byte
has been accepted by the backend, and RXIDLE means no input byte is offered.
The backend owns actual serialization and line timing. Reset empties both queues.

The [Sail wrapper](../../model/model/sys/uart.sail) accepts simultaneous
transport and register events in `uart_edge`. In the normal emulator a
platform tick drains pending output to the terminal. Receive offers and
backpressure are explicit harness inputs in the
[queue tests](../../model/model/unit_tests/test_io_route.sail).

This is an authored simulation wrapper, not a copy of OpenTitan RTL or complete
OpenTitan UART compatibility. It has no baud, parity, interrupt, FIFO-control or
serial-line implementation; software uses the declared polled subset. Upstream
empty-read behavior is deliberately replaced by an explicit refusal.

## Block-device start-from and backend

Choose an authored wrapper against the reviewed
[block-device contract](../../interfaces/block-device-contract.md) and
[Sail implementation](../../model/model/sys/block_device.sail). Mocha's pinned
IP inventory supplies UART and SPI controller/testbench pieces, not this logical
block slave. Importing another controller would add a second ABI, dependencies
and license incorporation without implementing the reviewed boundary.

`vos_block_device` implements that contract's PIO state machine, validation order,
staging bitmap, declared step counts, completion and reset. Geometry and positive
service steps are explicit parameters validated at elaboration. The external
backend supplies exactly the declared backing image and owns host persistence.
The wrapper does not initialize or recreate the medium on reset.

Backend effects occur only on explicit synchronous boundary outputs.
`backend_request_o` exposes the final step independently of the backend result.
The next edge samples `backend_error_i` and read data, publishes a normal read/write/flush
commit when successful, or publishes a write-tear request on failed WRITE. Reset
of a pending WRITE publishes a tear request and suppresses commit. The backend
applies the contract's supplied mask to its immediately preceding medium and
latched write payload at that boundary. Reset of READ/FLUSH has no medium effect.
There is no asynchronous callback or outstanding backend operation outside these
boundaries, so a canceled operation has no later write or completion to deliver.
An adapter with asynchronous I/O must establish an equivalent fence before use.
Successful backend WRITE/FLUSH means persistence is established before the edge
publishing DONE; a buffered host write is not sufficient.

### Host image implementation

Use the existing [`blkdev::image`](../../model/c_emulator/blkdev_image.h)
implementation through a thin Verilator adapter. It owns the image format,
geometry validation, exclusive run lock, synchronous persistence, sticky host
failure and optional receipts. Open the existing image and load its bytes before
releasing reset; fixture creation is an explicit operation and never a restart
side effect. Keep this implementation at its current owner; R1c-ii needs no new
generic persistence library.

The adapter translates the RTL's boundary events into image operations. It
maintains the medium bytes, applies each declared tear mask to the immediately
preceding block and latched payload, and calls `persist` with the resulting bytes.
It orders this work before the edge at which the RTL can publish DONE and supplies
the actual persistence result as the backend outcome. A command's failed host
persistence produces IO and leaves the host failure sticky. A reset tear is
persisted at its boundary before a later command can be admitted; failed
persistence refuses continued successful execution. Receipt completion failure
also refuses the run's evidence.

Share only this host-image implementation. Sail and RTL retain independent PIO
state transitions and event generation, and neither comparison derives its
expected medium from the other's result. Keep explicit inputs for partial writes,
reset/final-step ordering, media faults, misplaced reads and read/write/flush
errors. Check reopened raw image bytes with an independent reader, including
unchanged neighboring blocks. Independent transition evidence remains required.

The [host adapter](../../tools/cheri-equiv/vos_block_image.h) services the
final request or reset tear before raising the clock. A host write or sync
failure supplies no durable tear evidence. The image keeps the failure sticky,
and the adapter stops before clocking a reset whose tear could not persist.
`run.py rtl block-image-check` uses the pinned Verilator release and exercises
reopen, geometry and locking refusals, write-through and flush ordering, error
and reset tears, misplaced reads, and sticky host I/O failure. The SoC top must
connect this boundary to the integrated device and retain the separately
observed route and device effects.

## Mapped device port

The [device port](../../rtl/vos_device_port.sv) connects the generated map,
route, UART, block device and [revocation bitmap](#mapped-revocation-and-load-filter)
at the boundary after transport decoding. It
accepts one complete physical access on a rising edge with both `req_valid_i`
and `req_ready_o`. The sender supplies the original byte count, access kind,
authorization result and [memory-side](core-port-contract.md#memory-side)
address, transaction ID, write data, byte enables and tag. An upstream
transport must reject split or burst conversions that would turn a forbidden
access into a legal register operation.

The port rejects high address bits before enabling a slave. It selects only
the UART, block and revocation apertures. RAM, DTB, other apertures and holes yield an
error if sent here. The full map still needs separate destinations for RAM,
the immutable DTB and each remaining device. An authority refusal inhibits
all slaves. Fetches, nonordinary requests, tagged writes and incomplete or
misplaced strobes cannot change device state. The UART word occupies the
addressed half of the beat. Block and bitmap transfers occupy the full beat.

The route strobes report aperture selection for the accepted request.
The slave strobes report which device received it, including register-level
refusals. A successful slave operation takes effect at the acceptance edge.
The port holds one response with the original ID, data, clear tag and error
status until `rsp_ready_i` accepts it. A pending response prevents reissue.
Cold reset discards the response and clears the bitmap, UART and volatile controller state.
The [block reset rule](../../interfaces/block-device-contract.md#persistence-faults-and-reset)
still applies to a pending write.

`python tools/run.py rtl device-port-check` checks the map and register
owners, then supplies geometry, progress counts and initial medium bytes from
the [scalar composition](../../model/config/verifiedos.json). The
[input reader](../../tools/vos/cli/rtl.py#_port_fixture) uses the
[bounded multi-block fixture](../../tools/vos/block_authority.py#fixture).
The [testbench](../../tools/cheri-equiv/vos_device_port_test.cpp) independently
checks physical routes, slave strobes, response IDs and effects. It exercises
UART consumption and backpressure during a pending write, coincident progress
and register refusal, persistence through flush and reopen, failed read,
reset with a stalled response and reset at the final write step. A raw image
reader checks the tear mask and unchanged neighbors.

This test supplies the authorization bit and drives normalized requests.
The [ordered bus](#ordered-scalar-bus) connects AXI channels and SRAM tags to
this port. Core authorization, load writeback and
whole-SoC differential execution remain open.

## Ordered scalar bus

The [scalar bus](../../rtl/vos_scalar_bus.sv) connects the
[memory-side channels](core-port-contract.md#memory-side) to a bounded
[first-class SRAM window](core-port-contract.md#standalone-scalar-sram-path),
the [mapped devices](#mapped-device-port) and a read-only DTB input. One
address can be outstanding. The master must present operations in program
order, with each original access intact. It supplies authority, ordinary
access and load stripping with the address. The bus captures these decisions
before accepting write data. An early W waits for AW. A device or DTB request
waits for prior SRAM issues. Only an accepted endpoint can complete a device
operation. A stalled response holds its ID, status, data and tag without
repeating the effect. External drain waits for the response and the FIFO.

The bus accepts aligned single-beat fixed or incrementing accesses through
eight bytes. It rejects bursts without issuing their component accesses,
consuming the advertised write beats or returning the advertised error read
beats. A WLAST mismatch returns an error and blocks later requests until
reset because the write stream has lost its framing. Exclusive and atomic
operations are outside this profile. The single-beat atomic refusal supplies
both response channels when the operation requests read data. Unsupported
destinations cannot alias the local array. The DTB provider supplies an
aligned word and a presence bit. A missing word faults.

Run `python tools/run.py rtl scalar-bus-check` with Mocha populated. The
[channel test](../../tools/cheri-equiv/vos_scalar_bus_test.cpp) observes
route, slave strobe, SRAM issue, raw and filtered tags and final responses
separately. It checks stored and forwarded authority across ordered bitmap
publication, stalled UART read-back, burst and boundary refusals, reset
between AW and W, and the DTB interval with a supplied word. The
[host image adapter](#host-image-implementation) checks persistent block
effects through flush, reopen, read and a final-step reset tear.

With the pinned CHERI-CVA6 checkout also populated, run
`python tools/run.py rtl scalar-shim-check`. The
[shim test](../../tools/cheri-equiv/vos_scalar_shim_tb.sv) drives the imported
`axi_shim` at the staged configuration's widths. It exercises tagged stores
and loads, bitmap publication and clearance, UART lane selection, denied
accesses and delayed response acceptance. The shim grants a write before
the device effect and exposes only EXOKAY comparisons on its client side.
The test checks the B and R response codes directly. The
[live core trial](core-port-contract.md#scheduled-stores-and-platform-devices)
waits for successful device writes before retirement. It checks a
denied bitmap write and [data access faults](core-port-contract.md#data-access-faults)
on UART register and unclaimed IO accesses.

These simulations supply the access decisions and service slots. They
leave second-class memory, authenticated DTB loading, integrated reset,
shared fabric ordering, late buffered-store errors and full corpus
comparison to the core and SoC joins.

### Holding the scalar write queue after a stop

For R1c-ii-b, connect the [core stop output](core-port-contract.md#scalar-fail-stop)
to the [scalar top](../../rtl/vos_scalar_soc_top.sv). Suppress SRAM FIFO
issue on the stop edge and every later slot through the shared reset.
The core's own reset cannot release a queued store. The platform reset
must discard the queue before service resumes.

Under `rtl soc-top-check`, queue a tagged store, assert stop on its grant,
withdraw stop and keep offering slots. Require no issue and no loss of
the queued entry until reset. Check an empty queue and cleared data and
tag on reset, then exercise normal reads and writes. Independently remove
the immediate inhibit and the latch in compiled controls. With
[`rtl scalar-run --memory`](core-port-contract.md#scalar-fence-retirement),
resume grants after a real temporal fence timeout and check the same
inhibit through a core-only reset.

### Containing scalar bus and device effects

R1c-ii-h extends the [scalar top](../../rtl/vos_scalar_soc_top.sv)
stop latch to outstanding work. Present a stop request to the root of
trust on the fault edge and hold it until the shared reset. Use that
same signal to block SRAM grants and issue, device and ROM selection,
timer register accesses, UART character transfers and block progress.
The counter keeps time independently. An already committed effect stays
committed. An in-flight block write still requires its
[reset tear](../../interfaces/block-device-contract.md#persistence-faults-and-reset)
on the shared reset, even when a final step coincides with that reset.

Preserve the [ordered transport](#ordered-scalar-bus) through the stop.
An AXI response already offered must remain stable until accepted or
reset. The stopped core discards it. Complete other requests with decode
errors, zero read data and clear tags, including partial writes when the
remaining beats arrive. A core-only reset cannot restore endpoint access.

Run `rtl soc-top-check` with stop injected before dispatch, between address
and data, during load and device response processing and under response
backpressure. Check the request to the root of trust, the separate endpoint
strobes, both directions of UART traffic and all block commands. Vary the
stop point across the configured progress steps. Verify the reset tear
against reopened bytes and exercise normal traffic after reset. Require
compiled controls for lost containment and an incorrect stop indication.

### Scalar stop delivery to the root of trust

For R1c-ii-i, connect the latched stop in the scalar top to the
[one windowed watchdog](../spec.md#r-15-240) through two synchronizer
stages on an independent slow clock. Only the registered stop crosses.
Keep local containment immediate. At the watchdog, latch a reset request
for a synchronized stop even if an arm or pet arrives on that edge.
Only the watchdog domain's reset clears its bite. The [reset sequence](reset-power-sequence-table.md)
owns die reset and release.

Use the [Sail watchdog](../../model/model/sys/rot.sail#watchdog_pet)
and its [clock advance](../../model/model/sys/rot.sail#watchdog_advance)
as the reference. At each slow edge sample one RoT operation against
the elapsed count or advance by one tick if idle. Arm and successful
pet start a new interval at zero. Only a nonzero matching challenge
within the inclusive window succeeds. An unavailable draw leaves no
challenge. Map a successful all-zero draw to all ones. Bite clears the
challenge and freezes the count. Use the [scalar composition](../../model/config/verifiedos.json)
for the two test bounds. They remain placeholders.

Under `rtl soc-top-check`, vary the order of the two clock edges,
stop the scalar clock and check delivery, persistence across scalar
reset and clearing under watchdog reset. Exercise both endpoints of
the window, expiration without a pet, an early pet, replay, unavailable
entropy and a stopped core with a simultaneous RoT command. Compile
controls for a skipped synchronizer stage, a lost bite, a stale challenge
and an incorrect window. Under `rtl scalar-run --memory --traps`, follow
the late store, nested fault and fence timeout through the same bite.

The benches supply synchronized local resets and entropy results. The
[watchdog register port](#watchdog-register-port) checks management
requests. The installed holder and fabric, entropy source, schedule-derived
window, physical clock separation and synchronizer qualification,
die-wide reset and boot-counted recovery remain open.
These digital tests establish no fixed crossing time.

On 2026-12-30 at `5a4a8a264`, Verilator 5.054 exercised the
[watchdog](../../rtl/vos_rot_watchdog.sv) across the three clock-edge
orders and both inclusive bounds. The [SoC bench](../../tools/cheri-equiv/vos_soc_top_test.cpp)
refused eight requests on the stop edge and again after withdrawal.
It preserved stalled replies and checked reopened bytes after each
of three read, four write and two flush cuts. All 15 compiled controls
failed at their expected checks.

With `rtl scalar-run --memory --traps --devices`, the
[live core](../../tools/cheri-equiv/vos_scalar_core_tb.sv) latched the
bite on a denied retired store, both nested trap cases and a temporal
fence timeout. The bench advanced only the watchdog clock to receive
each stop. The device, memory and trap comparisons with Sail passed.
The staged core still reports CSR latch and load-port combinational
loop warnings. This comparison supplies simulation evidence only.
[Scalar stop and watchdog comparison](../implementation/retained-evidence/r1c-watchdog-20261230/manifest.json), SHA256 `8f236ea2537a6e433f7ab3adbf8120d51ff0e7fb721eb94237ee3650cdeec3d5`.

### Watchdog register port

For R1c-ii-j, replace direct commands in the
[scalar top](../../rtl/vos_scalar_soc_top.sv) with a request and response
port in the watchdog clock domain. Use the
[composed roster](../../model/config/verifiedos.json) to identify the
[sole management hart](../../model/model/sys/rot.sail#rot_is_composed_hart).
Require that trusted source ID and a separate authorization for the whole
operation. The scalar AXI port must still refuse every watchdog access.
Apply the [device route](../../rtl/vos_device_route.sv) to the full
physical request and use the [checked register layout](../implementation/contracts/device-registers.md#generated-contract-and-verification).
Accept only ordinary, aligned doublewords. Writes require all strobes and
a clear tag. Check [loads](../../model/model/sys/platform.sail#watchdog_load)
and [stores](../../model/model/sys/platform.sail#watchdog_store) separately.

Sample the register value or perform the command once on the slow edge
that accepts the request. A legal pet store completes even when its value
or timing causes a bite. Reads, refusals and stalled responses cannot pause
the counter. Hold the reply until consumed or until watchdog reset, with
zero data on writes and refusals. Preserve the [stop priority](#scalar-stop-delivery-to-the-root-of-trust)
and check that a stalled command cannot issue again.

Run `rtl soc-top-check` through the register port. Compare the successful
transactions with the observed counter, challenge and bite. Exercise
wrong directions, holes, malformed transfers, missing authority, other
harts, pending replies, reset and competing stop events. Kill compiled
changes to the holder check, authority, decode and command acceptance.
The fixture supplies trusted request metadata, slow clock and draw result.
Production still needs the management core, fabric identity and capability
derivation, entropy source, physical crossing and reset sequencer.

At `f5fa9307c` on 2026-12-31, Verilator 5.054 checked a challenge read
for every 16-bit hart ID. Only the composed management hart succeeded.
The [SoC bench](../../tools/cheri-equiv/vos_soc_top_test.cpp) exercised
both directions at every byte offset in the aperture, denied partial
strobes and held a read reply through expiry. All 19 compiled controls
failed at the expected checks.

In `rtl scalar-run`, the [live core](../../tools/cheri-equiv/vos_scalar_core_tb.sv)
stopped after a retired capability store failed. The bench stopped the
scalar clock and issued management requests. An arm without a grant
failed. An authorized arm succeeded and the next coincided with delivery
of the stop. The watchdog latched the bite, cleared the challenge and
returned the latched bit after the core reset. The capability traffic
comparison used retained Sail traces. The staged core still reports
width and CSR latch warnings.
[Watchdog MMIO and live scalar stop](../implementation/retained-evidence/r1c-watchdog-mmio-20261231/manifest.json), SHA256 `a3f9e1632f272a5b640c928b0cd254d3c075b717edfbe3fbf7900ec1fb12ef75`.

## Mapped revocation and load filter

Use the [mapped port](#mapped-device-port) for the kernel's ordinary
[bitmap word transactions](../../model/model/sys/platform.sail#revocation_word_index).
The [bitmap declaration](../../model/model/core/revocation.sail#revocation_bitmap_bytes)
sets the full aperture size. The [scalar composition](../../model/config/verifiedos.json)
sets the distinct main-memory interval that those bits cover. Only authorized,
aligned eight-byte accesses reach a word. Writes require all byte lanes and a
clear tag. A successful store replaces the whole word at the acceptance edge.
A read returns that word without a tag. Refusal preserves the bitmap. Cold
reset starts a new simulation with a clear bitmap and no pending response.
The integrated reset sequence must prevent stale memory or holder reuse.

The [load filter](../../model/model/extensions/CHERI/cheri_mem.sail#revocation_filter)
reads that same bitmap directly. Its input is a capability-width memory result
after any required tag stripping. Decode the stored word and select the granule
containing the capability's base. Preserve every payload bit. An incoming tag
survives exactly when that base is outside the interval or the selected bit
is clear. A lookup samples the bitmap as it stands before the edge. A write
on that edge is visible after it. The core must order publication before the
next affected load. The filter has no stall input or fabric request.

**Focused acceptance.** Drive the generated map through the device port and
check every word and covered granule against independently packed memory
values. Distinguish the base from an interior cursor, hit both interval
boundaries, and check live, revoked, untagged and re-enabled values. Exercise
word and aperture edges, malformed and unauthorized requests, a stalled
response, simultaneous lookup and publication, and reset. This check ends at
the filtered response. It supplies no proof of island placement, ECC, kernel
authority distribution, load retirement, fixed physical latency, or the
[multi-holder completion and reuse protocol](../assurance/rtl-cosimulation-harness.md#8-the-revocation-join).

The [sidecar](../../rtl/vos_revocation.sv) shares the device port's acceptance
edge. The separate `load_data_i` and `load_tag_i` inputs feed its combinational
lookup. Use `filtered_data_o` and `filtered_tag_o` before
[load transitivity](../../model/model/extensions/CHERI/cheri_mem.sail#cap_load).
Keep the raw memory tag for `cloadtags`. The
[device-port simulation](../../tools/cheri-equiv/vos_device_port_test.cpp)
compares the filter with the expected tag for each single-bit publication
and checks payload preservation even for untagged data. It drives the memory
result directly. The [standalone scalar SRAM test](core-port-contract.md#standalone-scalar-sram-path)
drives this lookup from the bounded array and store FIFO. Whole-system
comparison still needs both paths on the core and the committed destination.

## Focused acceptance

Generated register constants equal their owners. UART simulation checks status,
empty/full refusals, byte order, queue consumption, backpressure and reset.
Block simulation checks read/write/flush, step counts independent of polling,
last-block placement, overwritten staging, reset/ACK clearing, validation
precedence, malformed accesses and kinds, and reset winning the final-step tie.
An explicit external medium harness checks success persistence, torn-write masks,
read/flush errors, unchanged adjacent blocks and refusal after reset. The host
adapter additionally checks startup geometry and locking refusals, injected host
persistence failure, explicit reset with a pending write, and close/reopen raw
bytes independently of `blkdev::image`. No run may publish DONE before its
persistence result. Route tests cover DTB read, write/fetch refusal, unrelated
unclaimed IO and boundary crossing.
Standalone wrapper tests do not discharge actual host-image durability; that
requires the adapter checks above. Neither discharges capability enforcement
before the slave, NAND/ONFI/ECC/FTL, or whole-SoC differential execution.
