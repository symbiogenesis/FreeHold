# Scalar FPGA bring-up

[R3](../../PLAN.md#rtl-track) supplies the Verilator run and versioned SoC.
[M9](../../PLAN.md#m8m10-and-later) owns the board wrapper, build and replay.
The [ZINC case study](../background/inspirations.md#zinc-fpga) motivates
testing the loader and the measurement path before diagnosing a core failure.
Board selection, timing closure and execution remain open.

## Rehearse the memory path

As the scalar blocks become available, run the selected board flow on the
capability load/store path through address decode, tag storage, ECC and the
revocation filter. Use the intended bank count and fan-out where available.
Record any substitutes and unimplemented stages. Inspect the routed paths
through address distribution and the return mux as well as the arithmetic.
Report logic delay, routing delay and fan-out for the limiting paths. Before
adding a pipeline stage, check whether routing dominates and whether the
extra cycle would violate the fixed response time.

Use block RAM for a small rehearsal when the
[capability cases](../assurance/rtl-cosimulation-harness.md#first-capability-comparison)
fit. Keep their images, addresses, reset grants, tag semantics and scheduled
memory responses intact. Check that all reachable regions fit without
aliasing. If they do not, record the capacity limit and keep that exercise in
simulation. The [first FPGA profile](isa-profile.md#7-microarchitectural-mandates-carried-by-the-profile)
still applies, including Machine mode only, static prediction, Ztso and both
modeled latency classes. A cache or a host servicing misses would change the
experiment. This rehearsal earns no full-image or physical memory evidence.

## Exercise the loader end to end

R3 records the image placement, initial state, reset release, stop condition
and [boot observations](../implementation/contracts/boot-roster.md#6-the-run-the-event-log-and-the-digests)
needed to replay its run. M9 drives the actual host loader against the board
wrapper in simulation, then repeats the transaction on the board. Keep
loader acknowledgements and status bytes separate from the HTIF console.
For a serial link, drive the wire through the final received byte. The
[UART wrapper](platform-device-contracts.md#uart-character-wrapper) can
report idle while the backend is still shifting that byte.

- Verify the staged bytes and placement before releasing reset. Try a wrong
  image, a truncated transfer and reset during loading. None may start a
  partial or stale image. A clean reload must work after each refusal.
- Delay the receiver within the link contract. Check for loss, duplication
  and reordering across packet boundaries. Drop the final result byte and
  require an incomplete run even if the target already reported success.
- Once released, let the target perform every instruction and device action
  under its declared contracts. Keep loader writes disabled during execution.
  Record any external device backends. A host emulating a missing instruction
  or completing a boot step on the target's behalf invalidates the run.

### Scalar loader rehearsal

The [host loader](../../tools/vos/rtl_boot.py#load) takes the reviewed
[boot recipe](../implementation/contracts/boot-roster.md#4-the-image-recipe),
the ELF and configuration bytes, and an independent configuration digest.
It checks the image digest, disjoint physical loads, executable member
entries, first reset PC, initialized HTIF doubleword and placement under
the [SoC memory attributes](../../tools/vos/socmap.py#Region). The current
recipe uses one executable load per member and initializes data with
ordinary untagged bytes. Segment flags identify the expected loads.
Checking them does not establish capability confinement.

The [testbench port](../../tools/vos/rtl_boot.py#Port) must hold reset and
invalidate old work on every new attempt. It closes the write path before
reading back all physical loads in address order, their flags and tags,
the bound configuration identity, reset vector and reset state. Obtain the
readback independently from the staged target. A buffer of transmitted bytes
cannot detect a misrouted store. Release must atomically check the same
sealed attempt and fail if reset intervened. A running target must refuse
another load and all loader writes.

The [capture reader](../../tools/vos/rtl_boot.py#compare) takes that attempt's
[version-2 frame](../assurance/rtl-cosimulation-harness.md#411-version-2-wire-format)
and independent console bytes. Report a complete capture only after a clean
run and full transport drain without timeout or overflow. The reader checks
the hart and initial PC, issued words, synchronous traps, HTIF exit, console
and event digests under the [boot observation contract](../implementation/contracts/boot-roster.md#6-the-run-the-event-log-and-the-digests).
It refuses interrupts until the adapter's convention is qualified.

The [focused controls](../../tools/tests/test_rtl_boot.py#cases) load the
[composed fixture](../../tools/boot/fixture-recipe.json) into a sparse
memory test double and exercise interrupted writes, reset after readback,
substitution, truncation, write lockout and clean reload. A synthetic frame
at the fixture's actual entry, trap and HTIF store sites reproduces the
reviewed console and event digests. This tests the projection only.
The live loader below checks the same fixture against physical RTL
storage. M9 owns board transport.

### Live scalar loader

Use `python tools/run.py rtl scalar-run --boot-fixture` on the
[composed fixture](../../tools/boot/fixture-recipe.json) before applying
the loader to a production image. The [scalar bench](../../tools/cheri-equiv/vos_scalar_core_tb.sv)
must stage all loads over AXI while the core remains in reset. After
closing the loader, inspect the actual SRAM data and tags and the core
reset vector before authorizing release. Check configuration identity at
build and execution. Segment flags describe the host transfer. The SRAM
has no ELF metadata.

Use a fresh simulation for each attempt. Omit a nonzero write, change
a word and introduce a tag in separate attempts. Require the corresponding
physical readback refusal before any fetch. Reset after readback must
invalidate the release. A new attempt must then boot without any loader
write after release. Compare the same ELF on Sail and the live core.
Require every retirement including the environment call, trap return
and successful HTIF exit, the complete event sequence in recipe order
and the console bytes from [successful replies](../assurance/rtl-cosimulation-harness.md#52-compiled-client-and-terminal-writes).
Check the reviewed image, trace, console and event digests. Keep the
fixture separate from installed roster acceptance and board transport.

On `cae13ae81` the [scalar port](../../tools/vos/rtl_boot_port.py)
held all four failing attempts in reset under Verilator 5.054.
Attempt five loaded 224 bytes into the 64 KiB SRAM. Sail and RTL agreed
on 51 steps, 106 records, ten events, the bytes `FKS\n` and HTIF exit
zero. The capture includes the physical snapshots for all five attempts.
See [Live scalar boot, compiled terminal client and trap comparisons](../implementation/retained-evidence/r3-scalar-loader-20261231/manifest.json),
SHA256 `fead7c7939f91a6fbd9f8058daae7244ae3db4e7beffdf29fb4b5e66bdcefd20`.

## Separate execution from transport

Record host elapsed time for loading, waiting for the target, draining results
and checking them. Count bytes, round trips and retries by operation. If a
transfer repeats, identify the first repeated offset and reason before changing
the protocol. Batch transfers only where byte order and the observed result
survive replay.

Independently count clock edges in the testbench or isolated board harness.
State the clock, start and stop events, retirement convention and observable
wait conditions. For example, count from reset release through the same
retired exit store in Verilator and on the board. Compare cycles and
retirements for identical deterministic inputs and schedules, and explain
any difference before using the measurement. Mark overlapping waits explicitly.
Host elapsed time can include the entire target interval. Never add the two
or infer missing cycle counts from wall time. Sail's boot step count includes
traps and supplies no cycle reference.

Keep observations passive and outside the target. An overflowing trace
capture invalidates the comparison. It must never stall the core to keep up.
Leave unobservable quantities unmeasured. Preserve the
[counter exclusions](../spec.md#r-15-077) and [debug lifecycle](isa-profile.md#10-debug).

## Accept the board run

Bind each result to the R3 RTL and configuration, exact image and reference
expectations, board and part revision, memory map and schedule, wrapper and
loader versions, tool versions, build options, constraints and bitstream digest.
Retain the applied constraints and post-route reports for that bitstream.
Check pins and I/O standards, clocks and crossings, reset release, resource
fit, setup and hold slack. Review exceptions. An ignored required constraint,
unconstrained required path, negative slack or missing report leaves timing
open. A timing estimate from a faster tool flow cannot qualify another flow's
bitstream. Repeat affected checks when inputs change, including instrumentation.

Replay the [shared corpus](../assurance/rtl-cosimulation-harness.md#5-the-corpus-green-predicate)
and boot the unchanged composed image against M7.1's independently reviewed
console and event digests under R3's trap convention. Keep both verdicts.
Generate the per-member results from the declared manifest, including omissions,
timeouts, transport failures and mismatches. Preserve the first differing
effect or last complete observation, expected and observed exit, and raw
diagnostics separately from the suspected cause. A successful boot cannot
clear a corpus failure. A smaller build cannot qualify the final bitstream.
