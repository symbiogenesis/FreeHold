# SPDX-License-Identifier: Apache-2.0
# Adapted from ArenaPlan for FreeHold.
"""Untrusted gap placement and bounded optimization on validated instances.

Only search uses this domain reduction. Independent replay enumerates the
original buffers (including views) and checks the original constraints.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from math import gcd

from vos.planner.core import (
    MAX_INTEGER,
    Buffer,
    Instance,
    Placement,
    Pool,
    _check_placement,
    _coexist,
    _extents,
)

_INTERVAL_LIMIT = 512
_OBSTACLE_LIMIT = 128

type _Location = tuple[str, int]
type _Edges = set[tuple[str, str]]
type _Obstacles = dict[str, list[tuple[str, int, int]]]


@dataclass
class _Family:
    root: Buffer
    members: list[Buffer]
    domains: dict[str, range]


def _alignment(members: list[Buffer]) -> tuple[int, int] | None:
    """Intersect base ≡ -view_offset (mod alignment) for each family member."""
    start, step = 0, 1
    for member in members:
        modulus = member.alignment
        delta = -member.alias_offset - start
        if delta % modulus == 0 and step % modulus == 0:
            continue
        if step > MAX_INTEGER:
            # Only start can be in range. Avoid an unbounded product of moduli.
            if delta % modulus:
                return None
            continue
        common = gcd(step, modulus)
        if delta % common:
            return None
        factor = modulus // common
        # Solve step * k ≡ delta, dividing out any common factor first.
        start += step * ((delta // common * pow(step // common, -1, factor)) % factor)
        step *= factor
    return start, step


def _gaps(domain: range, blocked: list[tuple[int, int]]) -> Iterator[int]:
    """Yield aligned starts outside a union of forbidden integer start ranges."""
    cursor = domain.start
    for left, right in sorted(blocked):
        if cursor >= domain.stop:
            return
        if cursor < left:
            yield from range(cursor, min(left, domain.stop), domain.step)
        if cursor < right:
            cursor = right + (domain.start - right) % domain.step
    yield from range(cursor, domain.stop, domain.step)


def _reserved(pool: Pool, size: int) -> list[tuple[int, int]]:
    return [(left - size + 1, right) for left, right in pool.reserved] if size else []


def _domains(root: Buffer, members: list[Buffer], pools: dict[str, Pool],
             limits: dict[str, int]) -> dict[str, range]:
    allowed = set(root.allowed_pools)
    fixed = set()
    for member in members:
        allowed.intersection_update(member.allowed_pools)
        if member.fixed_pool is not None:
            allowed.intersection_update([member.fixed_pool])
        if member.fixed_offset is not None:
            fixed.add(member.fixed_offset - member.alias_offset)
    aligned = _alignment(members)
    if aligned is None or len(fixed) > 1:
        return {}
    start, step = aligned
    if fixed:
        offset = fixed.pop()
        if offset < start or (offset - start) % step:
            return {}
        start = offset
        step = MAX_INTEGER + 1
    domains = {}
    for name in sorted(allowed):
        # Every view fits inside the root. An empty family still has an address.
        end = (limits[name] if root.size else pools[name].capacity) - root.size + 1
        domain = range(start, end, step)
        first = next(_gaps(domain, _reserved(pools[name], root.size)), None)
        if first is not None:
            domains[name] = range(first, end, step)
    return domains


def _families(instance: Instance, pools: dict[str, Pool], limits: dict[str, int]) -> dict[str, _Family]:
    roots = {b.id: b for b in instance.buffers if b.alias_of is None}
    groups: dict[str, list[Buffer]] = {}
    for b in instance.buffers:
        groups.setdefault(b.alias_of or b.id, []).append(b)
    return {name: _Family(roots[name], members, _domains(roots[name], members, pools, limits))
            for name, members in groups.items()}


def _blocked(family: _Family, other: _Family, base: int, edges: _Edges) -> Iterator[tuple[int, int]]:
    for left in family.members:
        for right in other.members:
            if left.size and right.size and _coexist(left, right, edges):
                # Translate forbidden starts of each view to its root.
                relative = base + right.alias_offset - left.alias_offset
                yield relative - left.size + 1, relative + right.size


def _offsets(family: _Family, pool: Pool, placed: dict[str, _Location],
             families: dict[str, _Family], edges: _Edges, obstacles: _Obstacles | None = None) -> Iterator[int]:
    blocked = _reserved(pool, family.root.size)
    if obstacles is not None:
        # Exact search always reaches this family with the same predecessors.
        # Backtracking can change their pools and offsets, so cache only relative spans.
        if family.root.id not in obstacles:
            obstacles[family.root.id] = [
                (name, left, right) for name in placed
                if not family.domains.keys().isdisjoint(families[name].domains)
                for left, right in _blocked(family, families[name], 0, edges)
            ]
        for name, left, right in obstacles[family.root.id]:
            other_pool, base = placed[name]
            if other_pool == pool.id:
                blocked.append((left + base, right + base))
    else:
        for name, (other_pool, base) in placed.items():
            if other_pool == pool.id:
                blocked.extend(_blocked(family, families[name], base, edges))
    return _gaps(family.domains[pool.id], blocked)


def _placement(instance: Instance, placed: dict[str, _Location]) -> Placement:
    result = []
    for b in instance.buffers:
        pool, base = placed[b.alias_of or b.id]
        result.append({"id": b.id, "pool": pool, "offset": base + b.alias_offset})
    return result


def _priority(family: _Family) -> tuple[bool, int]:
    return (all(b.fixed_offset is None for b in family.members), len(family.domains))


def _simple_intervals(instance: Instance) -> bool:
    return (len(instance.pools) == 1 and not instance.pools[0].reserved and not instance.conflicts
            and all(b.alias_of is None and b.fixed_offset is None and b.size > 0 and len(b.intervals) == 1
                    for b in instance.buffers))


def _interval_greedy(instance: Instance, limit: int) -> Placement | None:
    """One native call for the complete batch. The caller checks every returned row."""
    import arenaplan

    rows = [(b.size, b.alignment, *b.intervals[0]) for b in instance.buffers]
    offsets = arenaplan.place(rows, capacity=limit)
    if offsets is None:
        return None
    pool = instance.pools[0].id
    return [{"id": b.id, "pool": pool, "offset": offset}
            for b, offset in zip(instance.buffers, offsets, strict=True)]


def greedy(instance: Instance, limits: dict[str, int]) -> Placement | None:
    """Propose one complete layout without scanning offsets. Caller checks it."""
    if _simple_intervals(instance):
        return _interval_greedy(instance, limits[instance.pools[0].id])
    pools = {p.id: p for p in instance.pools}
    if any(p.reserved and p.reserved[-1][1] > limits[p.id] for p in instance.pools):
        return None
    families = _families(instance, pools, limits)
    placed: dict[str, _Location] = {}
    order = sorted(families, key=lambda k: (_priority(families[k]), -families[k].root.size))
    edges = set(instance.conflicts)
    heights = {p.id: p.reserved[-1][1] if p.reserved else 0 for p in pools.values()}
    for name in order:
        family = families[name]
        choices = []
        size = family.root.size
        for pool in family.domains:
            offset = next(_offsets(family, pools[pool], placed, families, edges), None)
            if offset is not None:
                growth = max(0, offset + size - heights[pool]) if size else 0
                choices.append((growth, pool, offset))
        if not choices:
            return None
        growth, pool, offset = min(choices)
        placed[family.root.id] = pool, offset
        heights[pool] += growth
    return _placement(instance, placed)


@dataclass
class SearchResult:
    placement: Placement | None
    work: int
    complete: bool
    stop_reason: str = "budget exhausted"


def _peak(instance: Instance) -> int:
    """A lower bound on any legal single-pool interval batch."""
    events: dict[int, int] = {}
    for buffer in instance.buffers:
        start, end = buffer.intervals[0]
        events[start] = events.get(start, 0) + buffer.size
        events[end] = events.get(end, 0) - buffer.size
    active = peak = 0
    for tick in sorted(events):
        active += events[tick]
        peak = max(peak, active)
    return peak


def exact(instance: Instance, limits: dict[str, int], incumbent: Placement | None,
          budget: int) -> SearchResult:
    """Spend the remaining work on bounded search under all original constraints.

    Search exhaustion never certifies a claim. The independent checker
    reconstructs feasibility and the evidence replay owns any optimality claim.
    """
    result = SearchResult(incumbent, 0, False)
    if _simple_intervals(instance):
        minimum = _peak(instance)
        if minimum > limits[instance.pools[0].id]:
            return SearchResult(incumbent, 0, True)
        if incumbent is not None and _extents(instance, incumbent)[instance.pools[0].id] == minimum:
            return SearchResult(incumbent, 0, False, "cost bound reached")
        # Keep the native sweep's scaling for large batches.
        if len(instance.buffers) > _INTERVAL_LIMIT:
            return SearchResult(incumbent, 0, False, "interval count exceeds exact search limit")
    if not budget:
        return result
    pools = {p.id: p for p in instance.pools}
    families = _families(instance, pools, limits)
    if not families or any(not f.domains for f in families.values()):
        return SearchResult(incumbent, 0, True)
    # The first appearance of a family determines its position in the tie
    # break. All its aliases add a constant displacement to the root.
    first: dict[str, _Location] = {}
    heights = {p.id: p.reserved[-1][1] if p.reserved else 0 for p in instance.pools}
    for name, family in families.items():
        pool, domain = next(iter(family.domains.items()))
        first[name] = pool, domain.start
        if len(family.domains) == 1 and family.root.size:
            heights[pool] = max(heights[pool], domain.start + family.root.size)
    best = None
    if incumbent is not None:
        by_id = {r["id"]: (r["pool"], r["offset"]) for r in incumbent}
        best = (sum(_extents(instance, incumbent).values()), tuple(by_id[k] for k in first))
    edges = set(instance.conflicts)
    obstacles: _Obstacles | None = {} if len(instance.buffers) <= _OBSTACLE_LIMIT else None
    placed: dict[str, _Location] = {}

    def choices(family: _Family) -> Iterator[_Location]:
        total = sum(heights.values())
        size = family.root.size
        for pool in family.domains:
            for offset in _offsets(family, pools[pool], placed, families, edges, obstacles):
                growth = max(0, offset + size - heights[pool]) if size else 0
                if best is not None and total + growth >= best[0]:
                    if total + growth > best[0]:
                        break
                    key = tuple((pool, offset) if name == family.root.id else placed.get(name, first[name])
                                for name in families)
                    if key >= best[1]:
                        break
                yield pool, offset

    order = sorted(families.values(), key=lambda f: (_priority(f), -f.root.size))
    stack = [choices(order[0])]
    previous: list[int] = []
    while stack:
        root = order[len(stack) - 1].root
        if root.id in placed:
            pool, _ = placed.pop(root.id)
            heights[pool] = previous.pop()
        choice = next(stack[-1], None)
        if choice is None:
            stack.pop()
            continue
        if result.work >= budget:
            return result
        result.work += 1
        pool, offset = choice
        placed[root.id] = choice
        previous.append(heights[pool])
        if root.size:
            heights[pool] = max(heights[pool], offset + root.size)
        if len(stack) < len(order):
            stack.append(choices(order[len(stack)]))
            continue
        candidate = _placement(instance, placed)
        if not _check_placement(instance, candidate):
            result.placement = candidate
            best = (sum(heights.values()), tuple(placed[k] for k in families))
    result.complete = True
    return result
