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
