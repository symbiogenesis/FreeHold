# Keeping intermediate results local

When intermediate traffic limits the composed laptop, Q8 tests whether
sharing a tile speeds up the workload. Q4b asks the same question for the
selected optional inference kernels under a fixed grant. Use one comparison
for both when the cases coincide. The [frame experiment](../implementation/static-memory/transformations.md#intermediate-storage-comparison)
isolates the storage effect in an interpreter. Target results remain open.

[HyperVisual AI's FLINT description](https://hypervisualai.com/technology/)
attributes its external DRAM traffic and inference cycle figures to keeping
layer outputs in shared SRAM. Those figures establish neither an energy
ratio nor a gain from an API. FreeHold already keeps main memory on die.
The relevant cost is a write and subsequent reads through scheduled banks.
Use [explicit local storage](../spec.md#r-15-165) and static assignment.
The comparison needs no automatic cache mode, prefetch engine, runtime load
balancer or new ISA.

## Matched schedules

Select one hot path from producer input through the last required consumer.
Freeze input bytes and shapes, external layouts, output and error oracle,
worker, operating point, slot and bank grants, storage limits, concurrent
load and decision rule before timing. Keep the standing implementation.
Vary placement at one producer-consumer boundary at a time. Record any
unavoidable instruction or layout change. Preserve operation order within
each result, rounding, overflow behavior and observable effects. Check
output, errors and untouched regions against an independent reference.

| Schedule | Evidence from the emitted program |
| --- | --- |
| Full intermediate | Write the complete value to its planned main-memory class before consuming it. Count every consumer read. A forced spill diagnoses the opportunity and cannot serve as the performance baseline by default. |
| Local tile | Produce into the consumer's layout in an explicitly allocated scratchpad range. Show the capability authorizing each access and the last use before reuse. Count local stores and loads even when no main-memory copy remains. |
| Register fusion | Feed the next operation directly from live RVV values. Inspect allocated registers and final loads and stores. Attribute actual spills to the object, including spills of displaced live values. A fused source loop alone establishes no residency. |

If a schedule cannot fit, retain the failed constraint and smallest failing
case. A missing scratchpad declaration permits no assumed capacity. Use
an explicit bounded main-memory tile as a separate control when it helps
distinguish shorter lifetimes from a change of memory class. Never grant
more storage or a longer slot to make a comparison run.

## Choosing a legal schedule

For the selected path, enumerate a finite set of tile sizes, layouts and
fusion boundaries ahead of time. Record the search limits. Track each
value from definition through **all** consumers, including branches that
join later. Split a chain at a dependency or lifetime boundary. A useful
mixed schedule might retain a reused input tile in scratch, accumulate in
registers and write the final result directly into its destination.

- For multiple consumers of a pure computation, compare retaining its result
  through the last use with recomputing it. Overwrite in place only after
  the last read and the end of competing borrows. Price changed work in a
  separate row.
  Preserve capability bounds, initialization, alignment, revocation, tag
  effects and required erasure. Include simultaneous inputs, outputs, halos,
  reduction state, descriptors, padding, masks, wide accumulators and spills
  in the peak live set.
- Try a statically interleaved load of the next tile only where
  [core-issued transfers](../spec.md#r-15-118) fit. Charge both buffers,
  issue and register pressure, bank slots, fill and drain. Use serialized
  cost until the actual in-order issue and dependency schedule shows overlap.
- Test the last fitting and first overflowing register and scratch shapes,
  a short tail, a second consumer and a planned yield with live data.
  Respect [masked access timing](../spec.md#r-15-115b). Keep the same
  ownership, isolation and applicable constant-time obligations on final code.
- [Save live vector and matrix state to task-owned memory](../spec.md#r-07-014b)
  before yielding. Charge the stores and reloads. Recomputation requires
  ending the old live range, retaining every input and charging the repeated
  pure computation. At each crossing count the [padded boundary](../spec.md#r-07-040)
  once, including the [platform and clear costs](../spec.md#r-15-220) and
  [context term](../spec.md#r-15-220a). Reject a schedule that reads cleared
  state or treats an [overrun](../spec.md#r-07-014a) as a resumable yield.

## Evidence and decision

Retain the case and configuration identities, generated code, storage plan,
schedule, oracle results and raw measurements together. Report each case,
including regressions and refusals.

1. Reconcile logical bytes by object and direction with observed loads,
   stores and physical bank transactions. Eliminating one complete write
   and one complete read of a `B`-byte intermediate removes `2 × B` logical
   bytes at that boundary, before replacement traffic. Explain splits,
   coalescing, metadata, ECC, padded cycles, re-reads, format conversions,
   clear traffic and new spills.
   Report first-class SRAM, second-class bulk and local scratch separately.
   Never add logical bytes to the physical transfers that implement them.
2. Record reserved space and peak live bytes per class, register demand,
   code size, issue and stall cycles, sustained throughput, end-to-end time
   and energy per completed unit with calibration and uncertainty. Check
   worst-case execution and every affected slot and bank against its own
   grant. Keep cold setup and steady-state work visible. A lower average
   bandwidth demand cannot repair a missed deadline.
3. Compare the best feasible schedules against the strongest applicable
   software baseline under the declared objective. Require a resolved
   improvement after uncertainty and overhead on the composed workload,
   with the same quality, safety, power and timing limits. Otherwise keep
   the baseline. Missing evidence leaves the decision open. For a path in
   the [concurrent roster comparison](../implementation/contracts/matrix-margin.md#vector-only-release-comparison),
   charge its actual transfers once. Reducing traffic leaves the fixed
   reservation in place.

## Laptop video

If Q8 selects the [V-class decoder](../spec.md#r-15-238a), test colour
conversion and scaling inside that compartment. Compare the full temporary
surface with a strip including the filter halo and with a fused RVV loop.
Use the same pixel order, chroma siting, filter taps, intermediate rounding
and clipping. Check edges, odd tile tails, strides and padding against the
bit-exact reference. Charge any repeated halo reads and retained reference
frames. Keep the [decoder's output surface](../spec.md#r-12-084a), ownership
transfer, compositor read and scanout in the frame budget. None can be
removed by fusing across the compartment boundary.

## Optional inference

For Q4b follow the selected packed panel through RVV unpacking, contraction,
software scale application in its specified order and the next vector
operation. Test the input and output handoffs independently, then together.
Preserve the [original scale groups and activation representation](quantization-assessment.md#evidence-required-for-selection).
An elementwise activation can consume final accumulators directly. A row
normalization or softmax still needs its complete reduction. Charge the
retained row, extra pass or recomputation and verify the numerical sequence.
Use RVV throughout unless the matrix operation is independently qualified.
Keep exploratory matrix costs separate under the [GEMM contract](../implementation/contracts/matrix-margin.md#measurement-and-denominator).

- **Prompt processing.** Compare reuse of one expanded tile across prompt
  rows with fused unpacking for each use. Report the reuse count and the
  [full first-token interval](prompt-processing-term.md#quantity-and-proposed-text)
  alongside kernel time. Keep Q1's latency choice separate.
- **Batch-one generation.** Test short and declared contexts separately.
  Separate packed weights (including their scales and indices), KV reads,
  KV updates and intermediate traffic. Reconcile both KV placements with the
  [traffic budget](inference-demand.md#8-the-target-traffic-budget). Fusion
  cannot subtract a weight or KV stream that the algorithm still reads.
  The [symbolic rate calculation](../../components/inference-admission/README.md#scope)
  covers the declared streams. M6.8-ii must also show how the actual grants
  cover all additional traffic and timed work without counting a stream
  twice. A passing quotient alone leaves the target rate open.
