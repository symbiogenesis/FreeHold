# SPDX-License-Identifier: Apache-2.0
# Adapted from ArenaPlan for FreeHold.
"""Discover alignment witnesses for a single pool. Replay lives in core."""

from collections.abc import Sequence
from math import gcd

from vos.planner.core import Buffer, Pool, _aligned_extent

type _Set = tuple[int | None, list[Buffer]]
type _Witness = tuple[int, int | None, list[Buffer], str]


def _live_sets(roots: Sequence[Buffer]) -> list[_Set]:
    """Keep sets immediately before departures, after at least one arrival."""
    events = [(t, entering, i) for i, b in enumerate(roots) for s, e in b.intervals
              for t, entering in ((s, True), (e, False))]
    active: dict[int, Buffer] = {}
    sets = []
    tick = None
    remaining = 65536
    for t, entering, i in sorted(events):
        if entering:
            active[i] = roots[i]
            tick = t
        else:
            if tick is not None:
                sets.append((tick, list(active.values())))
                tick = None
                remaining -= len(active)
                if remaining <= 0:
                    break
            del active[i]
    return sets


def discover(roots: Sequence[Buffer], pool: Pool, floor: int, *,
             clique: list[Buffer] | None = None, target: int | None = None) -> _Witness | None:
    """Look beyond the raw peak. A lighter live set can need more padding."""
    if not roots or (target is not None and floor >= target):
        return None
    groups = _live_sets(roots)
    if clique is not None and clique:
        groups.append((None, clique))
    groups.sort(key=lambda group: -sum(b.size for b in group[1]))
    best = None
    transitions = 160000
    for tick, group in groups:
        # A common grid forces trailing padding on all but one root.
        # A coarser grid on a subset can help when one root has alignment 1.
        common = gcd(*(b.alignment for b in group))
        grids = {common}
        if len(group) > 14:
            grids.update(sorted({b.alignment for b in group}, reverse=True)[:8])
        for grid in sorted(grids):
            if grid == 1:
                continue
            members = group if grid == common else [b for b in group if b.alignment % grid == 0]
            bound = _aligned_extent(members, pool, "grid-v1")
            if bound > floor:
                floor = bound
                best = bound, tick, members, "grid-v1"
        if target is not None and floor >= target:
            return best
        # With one alignment and no fixed obstacles the grid bound is exact.
        if len(group) > 14 or len(pool.reserved) > 16 or (
                not pool.reserved and all(b.alignment == common and b.fixed_offset is None for b in group)):
            continue
        free = sum(b.fixed_offset is None for b in group)
        cost = (free * (1 << free) // 2) * (1 + len(pool.reserved) + len(group) - free)
        if cost > transitions:
            continue
        transitions -= cost
        bound = _aligned_extent(group, pool, "subset-v1")
        if bound > floor:
            floor = bound
            best = bound, tick, group, "subset-v1"
            if target is not None and floor >= target:
                break
    return best
