# Modeled device register declarations

U-10 supplies [the declaration](../../../interfaces/device-registers.json),
[its generator](../../../tools/vos/device_registers.py),
[Gallina accessors](../../../proofs/DeviceRegisters.v) and
[SystemVerilog constants](../../../rtl/generated/device_registers_pkg.sv).
Its acceptance predicate is the register-language slice in
[the prerequisite map](../../assurance/unassigned-proof-map.md).
R-05-083 owns field layout and generated access; R-05-138 owns the capability
through which a later HAL reaches the device; R-15-002b owns physical placement.

## Declaration and scope

Schema 1 uses a `platform` object with exactly the aperture keys discovered by
shape in the primary composition: an object with boolean `supported` and integer
`base`. Disabled declarations remain described. A separate `harness.htif` entry
covers the diagnostic port that the model enables externally. Neither object
copies a physical base address.

Each device states its kind and rationale. A `registers` device lists relative
register offsets, access modes, array-index domains, fields,
and optional overlapping transfer views. Fields have a name, least-significant
bit and positive width. UART words are 32 bits with four-byte alignment.
Other words are 64 bits with eight-byte alignment. Fields in one register may not
overlap; views explicitly name subdivisions or transfer aliases. No view may
extend outside the declared fields. Unused bits are absent from the field set.
An argument-free `command` has no field. Array domains are descriptive model
references; this slice emits no array address arithmetic or bounds-checking HAL.

The memory sequencer declares that CPU accesses are refused. The boot ROM is
memory. The [wrapper generator](../../../tools/vos/device_regs.py#sail_uart)
projects the checked UART offsets and status bits into Sail. The declaration
checks the [polled UART](../../hardware/platform-device-contracts.md#uart-character-wrapper)
and block device's delegated readers and writers alongside the direct
readers in `platform.sail`. The UART's combined queue transition is included
in the function review. `python tools/run.py rtl devicescheck` checks the pin.

## Model correspondence and changes

Every field supplies a binding to a named Sail function, type or constant from
the existing machine-readable bundle. Templates substitute the declared width,
shift, high bit or mask into the expected source fragment. Register bindings
likewise hold relative offsets to their source constants or decode conditions.
Missing definitions and mismatches refuse emission. Source hashes are checked
against the current model before a bundle is used.

The declaration also carries a co-read record: `reviewed_functions` fingerprints
the complete modeled MMIO reader and writer bodies and their dispatch functions;
`reviewed_layout_sha256` binds those judgments to the complete declaration.
The reviewed function roster must equal the source's MMIO roster, including the
delegated block-device functions and indexed-door helpers. A new branch, reader,
or field omission therefore refuses even if every remaining fragment still
matches. Comments and whitespace do not change function fingerprints.

Changing either side requires reading the complete changed function and its
declaration, checking that every returned or consumed register field appears
once, checking each explicit view, then recording both fingerprints. This is a
semantic review act. The emitter and `check --fix` cannot refresh review evidence.
The record preserves the reviewed coverage judgment; it is not a verified Sail
parser or a proof of semantic correspondence between Sail and Gallina.

## Generated contract and verification

`python tools/run.py device-registers emit` validates every input before writing
the two artifacts. `python tools/run.py device-registers check` validates the same
inputs and compares exact UTF-8 bytes. K-88 runs both emitters as host rows.
Duplicate JSON keys, unknown schema members, absent or extra devices, duplicate
registers or fields, overlap, out-of-word fields, stale bundle sources and stale
review records are findings, with no partial model interpretation.

The Gallina declaration specifies extraction mathematically as division by
`2^shift`, followed by remainder modulo `2^width`. Each emitted accessor uses
binary-natural right shift and bitwise mask with concrete literals. Its theorem
quantifies over every input word and equates that implementation with the declared
projection. The common theorem uses the standard library's checked shift and mask
identities. The proof gate audits assumptions and rechecks the generated module
in the kernel. No axiom or admission is introduced.

The RTL package emits the same relative offsets, shifts, widths and unshifted
masks. `python tools/run.py rtl lint` checks its SystemVerilog syntax. Behavioral
tests seed a shifted generated constant, a changed model field, omitted fields,
new apertures, invalid overlap and stale source coverage. Generated-byte checks
must reject an artifact-only shift; model correspondence must reject a source
shift even after the bundle and source-review fingerprint are refreshed.

These are pure value projections. They create no capability, perform no MMIO,
and prove no initialization, ownership transfer, timing, lifecycle, or hardware
refinement theorem. U-11 supplies HAL contracts; later implementation work must
derive device access from the root capability passed at construction.

## Device protocol and route comparison

Serengeti checks a functional device representation against Verilog before
using it in driver verification. Efeu composes the driver, controller and
peripheral as protocol peers. Apply both ideas to the existing block contract
by comparing observable transitions on each side of the MMIO boundary. Use
sDDF's explicit buffer ownership as the review lens for the existing staging
handoff. [Serengeti device protocol verification, seL4 Summit
2026](https://backend.sel4.systems/Summit/2026/slides/formalising-device.pdf)
· [SPI representation and equivalence artifact](https://github.com/au-ts/device-specification/commit/a752401ccafce79d613e749379b0dbc052147561)
· [Efeu, EuroSys 2025](https://doi.org/10.1145/3689031.3696093)
· [seL4 Device Driver Framework](https://trustworthy.systems/projects/drivers/)

Use the [block contract](../../../interfaces/block-device-contract.md) and the
[Sail transition owner](../../../model/model/sys/block_device.sail) as the
reference for a bounded comparison against the authored [RTL block
wrapper](../../../rtl/vos_block_device.sv). First compare one complete write and
one incomplete write with one eight-byte block in the fixture. In the
complete trace, select the block, stage every word, submit, advance all
declared progress events without polling, observe the terminal status and
acknowledge. In the incomplete trace, leave one word unstaged and require a
terminal refusal with no backend request. Compare the ordered bus decisions,
terminal status and result, backend command, block and payload, and the number
and position of commit events in the progress schedule. Drive the same declared
progress events on both sides.

Exercise a write to the staging data window while a valid prior command is
busy. It must fault with the pending payload and subsequent backend effect
unchanged. Compare the observable results of reset before terminal completion
with the wrapper's synchronous backend and the model's corresponding declared
fault input. A backend error, reset cancellation, or stale response remains
subject to the existing block contract. The first wrapper comparison can decide
the synchronous events it observes. Persistence and asynchronous callback
identity require the backing adapter.

Sockeye makes address acceptance and forwarding explicit in a decoding graph.
Apply its endpoint query to the static composition by deriving the route inputs
from the declared aperture and register extents. For the block aperture,
compare the first and last complete aligned accesses, accesses crossing an
aperture end, and an unused address inside the aperture. The route may select
the block wrapper for an internal hole. The wrapper must reject the transfer
without requesting backend work. Keep the aperture route verdict and register
verdict in the result, together with the exact composition and wrapper identities.
[Schwyn, Hardware Configuration With Dynamically-Queried Formal Models,
§§3.1 and 4](https://barrelfish.org/publications/ma-schwyda-hwconf.pdf) ·
[Sockeye, SOSP 2026](https://arxiv.org/abs/2510.27485v3) ·
[Upstream model revision, 2026-11-27](https://gitlab.inf.ethz.ch/project-opensockeye/sockeye/-/commit/e7ed7bf7596fa9bba1a231c420046b1c7fb9d943)

Acceptance requires an independent reading of the RTL effects, full traces
through acknowledgement, and refusals when a control changes the selected
endpoint, allows a busy write, or makes completion depend on a status poll.
Reuse the [route module](../../../rtl/vos_device_route.sv) and emitted layout.
The existing [authority member](../../../corpus/block-authority.s) supplies the
separate architectural check that denied capability accesses cannot reach the
device. The transition comparison is bounded evidence for the selected traces.
Closing the driver, dispatch and RTL refinement obligations still requires their
stated joins.

### Integrated device qualification comparators

R1c-ii and R2 carry the bounded block comparison into the composed map and
transport. Barrelfish's hardware-configuration work queries an explicit
address-decoding model. Sockeye uses a common language for decoding,
platform configuration and property queries. Its SMT results are relative to
the formalized hardware, including manual interpretations. For FreeHold,
the comparable evidence is independently derived endpoint reachability,
access-width refusal and internal register decode against the generated
physical map. Route acceptance, register effects and the authority check each
need their own observation. [Barrelfish hardware configuration](https://barrelfish.org/publications/ma-schwyda-hwconf.pdf) · [Sockeye, SOSP 2026](https://people.inf.ethz.ch/bfiedler/papers/sosp26_sockeye.pdf) · [R1c-ii and R2 handoff](../../../PLAN.md#q49)

Velosiraptor synthesizes privileged memory-control sequences from a
declarative hardware map and checks their effect against that model. The
transferable method is to compare ordered control operations against an
independent state-transition specification. This register declaration
generates accessors and field projections. The local HAL and device wrapper
still own command sequencing, acknowledgment, refusal and reset behavior.
[Velosiraptor, ASPLOS 2025](https://retoachermann.ch/static/papers/achermann-2025-velosiraptor.pdf) · [Device access authority](../../spec.md#r-05-138)

μUSB derives small TrustZone drivers by recording and lifting observable
USB transactions from a fuller implementation. Such traces can inform test
cases for local device state machines with a declared hardware and protocol
domain. The relevant local evidence is independently observed commands,
effects and completions, including reset and incomplete transfers. Genode's
pluggable USB controller demonstrates client survival across controller
restart. The local proof still has to bind every accepted completion to the
live generation and discharge in-flight DMA before reuse.
[μUSB, OSDI 2026](https://www.usenix.org/conference/osdi26/presentation/zhang-xuankai) · [Genode 26.11 USB driver](https://genode.org/documentation/release-notes/26.11) · [Block device contract](../../../interfaces/block-device-contract.md) · [Reuse authority](../../spec.md#r-08-006)
