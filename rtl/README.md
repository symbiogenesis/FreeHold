# RTL

This tree contains the curated scalar configuration and capability format, the SoC address map and decoder, and a mapped port for UART, block and revocation transactions. The release requires a versioned, lint-clean, elaborated SoC top. Core and fabric integration remain open.

## 1. Source ownership <a id="1-the-rule-this-tree-keeps"></a>

Imported cores stay in their upstream repositories. `rtl filelist` combines the paths. Follow the [RTL editing rules](../AGENTS.md#before-editing-the-model-or-rtl) and [upstream licensing record](../THIRD-PARTY.md).

## 2. Files <a id="2-what-is-here"></a>

| File | Kind | Role |
| --- | --- | --- |
| [synthesis-provenance.md](synthesis-provenance.md) | authored | Build mechanism for each claimed absence under R-15-103. K-76 checks agreement with the absence contract and configuration literals |
| [vos_c_class_config_pkg.sv](vos_c_class_config_pkg.sv) | authored | C-class synthesis literals in the imported core's configuration record |
| [vos_cheri_pkg.sv](vos_cheri_pkg.sv) | authored | Frozen 64+1-bit CHERI capability representation and operations |
| [vos_cva6_cheri_pkg.sv](vos_cva6_cheri_pkg.sv) | authored | CVA6's package name and API over `vos_cheri_pkg`, with Sail's fault causes and `mtval` layout. The [RTL file list](../tools/vos/cli/rtl.py) substitutes it in the imported package's position |
| [vos_soc_map_pkg.sv](vos_soc_map_pkg.sv) | generated | Region bounds, permissions and aperture geometry from the [frozen composition](../model/config/verifiedos.json) and Sail's revocation bitmap size. K-88 verifies the [generator output](../tools/vos/socmap.py) |
| [vos_soc_decode.sv](vos_soc_decode.sv) | authored | Region containment, PMA permissions and aperture decode |
| [vos_dictionary_decode.sv](vos_dictionary_decode.sv) | authored | Standalone instruction dictionary decode at the [reference bundle geometry](../docs/hardware/isa-profile.md#11-the-instruction-encoding) |
| [vos_scalar_width_pkg.sv](vos_scalar_width_pkg.sv) | authored | Frozen transport/store rotation under [the scalar staging contract](../docs/hardware/scalar-width-transform-contract.md) |
| [vos_sram_fifo.sv](vos_sram_fifo.sv) | authored | Ordered codeword updates and per-byte store forwarding for first-class SRAM |
| [vos_sram_path.sv](vos_sram_path.sv) | authored | Bounded scalar data port with split load addresses, flat tagged memory and a [mapped filter interface](../docs/hardware/core-port-contract.md#standalone-scalar-sram-path) |
| [vos_uart.sv](vos_uart.sv) | authored | Bounded polled character backend, no physical UART timing |
| [vos_block_device.sv](vos_block_device.sv) | authored | Logical PIO/progress/reset/tear interface to a synchronous external medium |
| [vos_device_route.sv](vos_device_route.sv) | authored | DTB/error routing over the composed map |
| [vos_device_port.sv](vos_device_port.sv) | authored | Physical access routing, word lanes and response handshakes for UART, block and revocation PIO |
| [vos_scalar_bus.sv](vos_scalar_bus.sv) | authored | [Ordered single-beat AXI transport](../docs/hardware/platform-device-contracts.md#ordered-scalar-bus) to tagged SRAM, mapped devices, the [timer comparator](../docs/hardware/core-port-contract.md#scalar-boundary-timer) and a DTB provider |
| [vos_scalar_soc_top.sv](vos_scalar_soc_top.sv) | authored | Core-facing scalar SoC top binding `vos_scalar_bus` to the immutable DTB ROM image reader under `rtl soc-top-check` |
| [vos_rot_watchdog.sv](vos_rot_watchdog.sv) | authored | [Slow-clock watchdog](../docs/hardware/platform-device-contracts.md#scalar-stop-delivery-to-the-root-of-trust) with a [management-only register port](../docs/hardware/platform-device-contracts.md#watchdog-register-port), challenge response and window expiration |
| [wt_cache_subsystem.sv](wt_cache_subsystem.sv) | authored | [Cache-free trial](../docs/hardware/core-port-contract.md#cache-free-core-elaboration-trial) for the staged core's instruction, load and store ports. Selected by `rtl flatcheck` and `rtl scalar-run` |
| [vos_scalar_fault_guard.sv](vos_scalar_fault_guard.sv) | authored | [Scalar fail-stop](../docs/hardware/core-port-contract.md#scalar-fail-stop) for the flat core's memory failures and nested synchronous faults |
| [vos_scalar_fence.sv](vos_scalar_fence.sv) | authored | [Scalar fence retirement](../docs/hardware/core-port-contract.md#scalar-fence-retirement) across the core and SRAM store queues |
| [vos_revocation.sv](vos_revocation.sv) | authored | Bitmap register slave and [base-keyed tag filter](../docs/hardware/platform-device-contracts.md#mapped-revocation-and-load-filter) over the scalar composition's covered interval |
| [vos_device_regs_pkg.sv](vos_device_regs_pkg.sv) | generated | `rtl device-regs` emits UART constants and modeled block geometry bounds. K-88 checks the indexed bytes, Mocha revision, UART declarations and block bounds. `rtl devicescheck` reads the UART values from Mocha |
| [generated/device_registers_pkg.sv](generated/device_registers_pkg.sv) | generated | `device-registers emit` derives MMIO offsets and bit fields from the [register declarations](../interfaces/device-registers.json). K-88 checks the output |

The [platform device contracts](../docs/hardware/platform-device-contracts.md)
define standalone and mapped UART, block-device, revocation and routing acceptance.

## 3. Validation evidence <a id="3-what-each-has-been-held-to-and-what-it-has-not"></a>

- **Elaboration.** The pinned baseline and curated arms elaborated. The curated arm passed the structural and changed-line width checks. With the core gitlink populated, `python tools/run.py rtl scalarcheck` drives the staged decoder, branch and capability units and the data and trap helpers. [Scalar staging evidence and remaining diagnostics](../docs/hardware/scalar-width-transform-contract.md#acceptance-evidence)
- **Address decode.** The decoder independently checks full-access region containment, PMA permission and aperture containment. Simultaneous fetch and store signals deny permission. Permitted, unclaimed ordinary reads inside the composed DTB interval select the DTB image. Other unclaimed IO is refused. [Routing contract](../docs/hardware/platform-device-contracts.md#unclaimed-io-and-the-attested-device-tree)
- **Scalar data port.** The [SRAM simulation](../tools/cheri-equiv/vos_sram_tb.sv) runs the FIFO, flat array and mapped bitmap together. It checks the raw and delivered granule against an independent byte image while varying alignment, overlapping stores, service slots, load cancellation and revocation. The imported core and fabric are outside this test.
- **Capability format and operations.** K-79 compares widths, derived values and packings with `cap_format.sail` and `cap_common.sail`. The lint-clean RTL package runs in Verilator against text vectors generated by Sail. The vectors exhaust the 19-bit bounds encoding and all permission masks for narrowing. For five wrappers, the vectors exercise only the underlying operations. [Cross-check testbench](../tools/cheri-equiv/)
- **Instruction semantics.** [Live scalar execution](../docs/hardware/core-port-contract.md#live-scalar-execution) compares complete retirement frames for selected capability and integer programs with Sail. Full corpus comparison and RTL refinement remain open. [Co-simulation harness](../docs/assurance/rtl-cosimulation-harness.md)

## 4. Remaining curation <a id="4-what-is-owed"></a>

- **Datapath.** Check the register views through retirement. Complete the [canonical capability decode](../docs/hardware/scalar-width-transform-contract.md#canonical-capability-decode) for conditional moves and memory operations. The [machine trap capabilities](../docs/hardware/core-port-contract.md#machine-trap-capabilities) now use the commit-stage CSR bank. [Next datapath layer](../docs/hardware/scalar-width-transform-contract.md#the-next-layer)
- **Structural removals.** Replace caches with flat SRAM and remove the PMP wrapper shells. [Synthesis provenance](synthesis-provenance.md#4-what-no-parameter-reaches-and-what-that-costs)
- **SoC top.** The [live scalar trial](../docs/hardware/core-port-contract.md#scheduled-stores-and-platform-devices) connects the staged core to the mapped device port at `CLEN = XLEN`. The register and PCC ports carry the decoded capability record, whose width sets `PCLEN`. The trial checks [load and direct-store faults](../docs/hardware/core-port-contract.md#data-access-faults). Bind production access decisions and the [watchdog bite](../docs/hardware/platform-device-contracts.md#scalar-stop-delivery-to-the-root-of-trust) to the platform and compare whole-map decode with Sail's `pmaCheck` and routing policy. [Memory and register widths](../docs/hardware/scalar-width-transform-contract.md#seam-2-decisions) · [Device integration](synthesis-provenance.md#4b-the-platform-devices-route-and-what-the-reference-carries-that-this-design-does-not)

The [ISA profile](../docs/hardware/isa-profile.md#6-exclusions) excludes `CRAM`, `CRRL` and `CSetBoundsExact` (R-15-007k, R-08-011). RTL uses bit-vector accessors for bounds, top and offset and `$countones` for permission narrowing. `capToString` is Sail's debug printer.

## 5. Running it

Use `python tools/run.py rtl --help` for command options. The [tool guide](../tools/README.md#one-entry-point-and-the-commands-under-it) describes each RTL check; its [running examples](../tools/README.md#running-them), [filesystem placement](../tools/README.md#where-a-file-lives-and-which-lane-touches-it) and [check schedule](../tools/README.md#check-scheduling-during-fan-out) govern execution and validation.
