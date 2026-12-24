# Protected copy placement

The [host checker](../../../tools/vos/protected_placement.py#check) exercises
[powered placement](../../spec.md#r-15-200b) and inventories copies for
[power-loss review](../../spec.md#r-15-200a). It checks one bounded graph
with a private document, private media, a saved context and a single-line
display projection. The [remanence decision](../../hardware/remanence-threat-decision.md#3-production-construction-and-alternatives)
keeps physical protection and the simultaneous release workload open.

## Inputs and decision

A caller supplies the [independent inventory](../../../tools/vos/protected_placement.py#Inventory)
before examining the candidate. It binds the exact configuration bytes, a
[planner instance](../portable-memory-planner.md#portable-model-and-checked-selection), physical
pool bases, the complete named copy and transfer population, and one display
authorization. Each site names its planner buffer. The candidate supplies a
placement and [observations](../../../tools/vos/protected_placement.py#Observation)
of the actual ranges, roles, transfers and scans. The trial trusts the
inventory and observation boundary. Deriving them from one candidate would
lose the omission check.

1. Recheck planner feasibility with [ArenaPlan's `check_placement`](https://github.com/symbiogenesis/ArenaPlan/blob/15122b21d52f42e34505302e9380300318775154/arenaplan/core.py).
   Resolve each pool against the [composition](../../../model/config/verifiedos.json)
   with the [same region reader as the RTL map](../../../tools/vos/socmap.py#composition).
   Pools occupy disjoint complete granules in single readable, writable
   main-memory regions. Recompute every physical address and size. Reject
   any missing, duplicate or extra copy or transfer, including saved state.
2. Follow private data through every directed transfer, including encodings,
   shares, DMA and restored mappings. Join any copies touching a common
   physical granule, even after an earlier lifetime ends. This conservative
   closure assumes no wipe and grants no exemption for representations.
   Reject any path into second-class memory, public output, capture,
   diagnostics, test or backup. Saved state must remain live from its
   unique save through each restore.
3. Require both private inputs in the same projection step. Copy the
   complete raster from the frame to an equally sized line buffer before
   scanning. Both pixel allocations are exclusive, with continuous lifetimes
   through use and no other transfer routes. The observed scan must match
   the authorized source, projection, display, session, observer and
   half-open interval. These checks assume the projection identifier names
   the intended transformation. A separate proof must establish pixel
   contents and actual destination.
4. Charge every edge one full source read and one full destination write
   in its declared tick, including both projection inputs. Charge the line
   size on each scan tick. Sum concurrent demands before comparing to the
   supplied bytes per tick. Require completion by the declared deadline.
   Ticks and grants are caller-supplied model inputs. Physical service and
   measured latency require separate evidence.

## Reproduction and limits

Run `python tools/run.py test --only test_protected_placement`. The
[focused cases](../../../tools/tests/test_protected_placement.py) join the
tracked scalar map to a bounded planner placement. They challenge inventory
omissions, aliases, permissions, wrong display and session, delayed reuse,
malformed ranges and budget exhaustion. A successful trial binds the input
snapshot by digest and reports the protected sites, physical bytes reserved
once across shared granules, total and peak traffic, and finishing tick.
Replay by calling the checker on the same inputs and comparing the entire
[trial](../../../tools/vos/protected_placement.py#Trial).

Q50d-ii retains the actual software, netlist and peripheral census, lifetime
and cut evidence, pixel correspondence, joint physical qualification,
fault-protected commit and measured workload. The checker issues no
production verdict.
