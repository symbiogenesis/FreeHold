# Exact holders of the installed restart grants

Run `python tools/run.py capability-reachability --supervisor`.
The `holders` section uses the same manifest-checked capture and ordered
states as the supervisor walk. Each stop lists the physical addresses
and register indices for each issued word.

Q49b-vi takes the complete ordered [scalar stops](../../assurance/proof-reuse/hardware.md#stopped-scalar-authority-on-the-signed-development-image)
and the installation schedule from the same signed development replay.
The caller verifies the retained evidence and checks each stop. For each
issued old and fresh grant, find every occurrence of its entire packed word
in tagged RAM and tagged merged, program counter and machine trap registers.
Count untagged register matches separately as data.

## Expected holders

Reconstruct the global read/write grants from the consecutive eight-byte
targets at `grant_slots` and match each word to the corresponding installed
root. At reset and kernel entry they have no holders. From first supervisor
dispatch through the storage and copy transfers, both installation arrays
remain tagged. The [kernel effects](../../../kernel/src/effects.c) keep the
active generation's three roots and, from the third dispatch of each
generation, unit 1's grant for root 0. Use the
[target layout](../../../kernel/include/vos_effects.h) with the
[three-unit configuration](../../../components/supervisor/test/context_join.c)
and the [supervisor record sizes](../../../components/supervisor/include/vos_supervisor.h).
The old copies remain through the last pre-retirement stop. The first fresh
dispatch must show the replacement roots and cleared unit grant.

The publication stop precedes the store. Starting at the filtered reload,
all old copies in RAM must fail the bitmap test keyed by the grant's target
base. The fresh copies must pass. A passing tag assumes a reader with
sufficient load permissions. The bitmap leaves c17's old copy intact until
its explicit clear. The old reload leaves only data in c16. The fresh
reload installs fresh root 0 there through the observed c17 clear.

## Acceptance

Require exact agreement at every stop, including the complete position sets
and per-grant revocation results. Reject missing or extra copies, swaps,
misplaced register or RAM tags, displaced bitmap bits, an incomplete stop
sequence and a changed grant encoding. Exercise these refusals on changed
copies of the retained records. Report each target, its physical holders and
the subset of tagged RAM copies that pass the load filter.

This inventory excludes wider or differently encoded authorities, privileged
reader reachability, devices, unobserved steps and actual handoff completion.
It supplies no reuse or production verdict.
