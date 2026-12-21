# SPDX-License-Identifier: Apache-2.0
"""Matched immutable-layout comparisons and refusal controls."""

from collections.abc import Callable
from dataclasses import replace
from itertools import product

from tests.harness import Case, ensure
from vos import elastic_pool as pool
from vos import pool_geometry as geometry
from vos import revocation as rev


def refused(call: Callable[[], object], reason: str) -> None:
    try:
        call()
    except geometry.GeometryError as exc:
        ensure(reason in str(exc), f"wrong refusal: {exc}")
    else:
        raise AssertionError(f"accepted without {reason}")


def alternating_class_demand() -> None:
    seed = pool.fixture().plan
    arena = replace(seed, span=96, quarantine_allowance=96)
    standing = geometry.packed(arena, (0, 0, 0, 0, 1))
    candidate = geometry.packed(arena, (1, 1, 0, 0))
    demands = (
        geometry.Snapshot("small", (), (geometry.Request(0, 9), geometry.Request(0, 13))),
        geometry.Snapshot("large", (), (geometry.Request(1, 21), geometry.Request(1, 30))),
        geometry.Snapshot("small-again", (), (geometry.Request(0, 16), geometry.Request(0, 16))),
    )
    result = geometry.compare(standing, candidate, demands)
    ensure(result.names == ("small", "large", "small-again"), "demand order changed")
    for layout in (result.standing, result.candidate):
        ensure((layout.reserved_span, layout.slot_bytes, layout.gap_bytes,
                layout.tail_bytes) == (96, 96, 0, 0), "matched backing charge changed")
    ensure(result.standing.snapshots[0][0] == geometry.ClassResult(0, 4, 0, 2, 2, 0, 10),
           "small demand or payload slack changed")
    ensure(result.standing.snapshots[1][1] == geometry.ClassResult(1, 1, 0, 2, 1, 1, 11),
           "class stranding disappeared")
    ensure(result.candidate.snapshots[1][1] == geometry.ClassResult(1, 2, 0, 2, 2, 0, 13),
           "candidate large demand or slack changed")
    ensure(result.improves_fixture, "same span and better class fit should improve fixture")
    ensure(not geometry.compare(candidate, standing, demands).improves_fixture,
           "regressing large requests cannot improve fixture")


def partly_live_slab() -> None:
    standing = pool.fixture().plan
    candidate = geometry.packed(standing, (0, 1))
    demand = geometry.Snapshot("partly-live", (geometry.Hold(64, 16, "live", 0),),
                               (geometry.Request(0, 11), geometry.Request(1, 31)))
    result = geometry.compare(standing, candidate, (demand,))
    ensure(result.standing.snapshots[0][0] == geometry.ClassResult(0, 2, 1, 1, 1, 0, 5),
           "only the live slot should be blocked")
    ensure(result.candidate.snapshots[0][0] == geometry.ClassResult(0, 1, 1, 1, 0, 1, 0),
           "the pinned slab cannot serve another small request from free large backing")
    ensure((result.candidate.reserved_span, result.candidate.slot_bytes,
            result.candidate.gap_bytes, result.candidate.tail_bytes) == (64, 48, 16, 0),
           "layout gap not charged")
    ensure(not result.improves_fixture, "a class miss cannot be traded for layout bytes")
    resized = geometry.packed(standing, (1, 0, 0))
    refused(lambda: geometry.compare(standing, resized, (demand,)), "retain held extent")


def illegal_base_fragmentation() -> None:
    standing = pool.fixture().plan
    # Forty consecutive free bytes between live and retained extents can
    # contain a 32-byte interval, but not one with the admitted alignment.
    demand = geometry.Snapshot("fragmented", (geometry.Hold(64, 16, "live", 0),
                                              geometry.Hold(120, 8, "retained")),
                               (geometry.Request(1, 32),))
    result = geometry.compare(standing, standing, (demand,))
    ensure(result.candidate.snapshots[0][1] == geometry.ClassResult(1, 1, 1, 1, 0, 1, 0),
           "free byte total incorrectly became an available large slot")
    illegal = replace(standing, slots=((64, 0), (80, 1), (112, 0)))
    refused(lambda: geometry.compare(standing, illegal, (demand,)), "unaligned")
    ensure(not result.improves_fixture, "unchanged geometry should supply no improvement")


def full_extent_with_retained_granule() -> None:
    plan = replace(pool.fixture().plan, classes=(pool.SizeClass(64, 64),),
                   slots=((64, 0),))
    demand = (geometry.Request(0, 64),)
    before = geometry.Snapshot("retained", (geometry.Hold(88, 8, "retained"),), demand)
    after = geometry.Snapshot("unheld", (), demand)
    result = geometry.compare(plan, plan, (before, after))
    ensure(result.names == ("retained", "unheld"), "held snapshot omitted")
    ensure(result.candidate.snapshots == (
        (geometry.ClassResult(0, 1, 1, 1, 0, 1, 0),),
        (geometry.ClassResult(0, 1, 0, 1, 1, 0, 0),),
    ), "retained granule must block the full extent until absent from the fixture")
    # This only compares declared snapshots, not the validity of a transition.
    fragment = replace(before, holds=(geometry.Hold(88, 1, "retained"),))
    ensure(geometry.compare(plan, plan, (fragment,)).candidate.snapshots[0][0].fits == 0,
           "a held byte must still count as retained backing")


def legal_span_improvement() -> None:
    seed = pool.fixture().plan
    standing = replace(seed, span=128, slots=((64, 0), (96, 0), (128, 1)))
    candidate = geometry.packed(standing, (0, 0, 1))
    demand = geometry.Snapshot("all", (), (geometry.Request(0, 16), geometry.Request(0, 16),
                                          geometry.Request(1, 32)))
    result = geometry.compare(standing, candidate, (demand,))
    ensure((result.standing.reserved_span, result.standing.gap_bytes,
            result.standing.tail_bytes) == (96, 32, 32), "standing gap charge wrong")
    ensure((result.candidate.reserved_span, result.candidate.gap_bytes,
            result.candidate.tail_bytes) == (64, 0, 64), "candidate span charge wrong")
    ensure(result.standing.snapshots == result.candidate.snapshots,
           "compaction cannot change class demand")
    ensure(result.improves_fixture, "smaller same-demand extent should improve fixture")


def reject_unmatched_or_unsupported_layouts() -> None:
    plan = pool.fixture().plan
    demand = geometry.Snapshot("large", (), (geometry.Request(1, 32),))
    for changed in (replace(plan, island=1), replace(plan, memory_class=1),
                    replace(plan, span=128), replace(plan, quarantine_allowance=65),
                    replace(plan, classes=tuple(reversed(plan.classes)), slots=((64, 0), (96, 1)))):
        refused(lambda changed=changed: geometry.compare(plan, changed, (demand,)),
                "comparison changes")
    no_large = geometry.packed(plan, (0, 0, 0, 0))
    refused(lambda: geometry.compare(plan, no_large, (demand,)), "omits a demanded class")
    refused(lambda: geometry.compare(plan, plan, (demand, demand)), "duplicate")
    refused(lambda: geometry.compare(plan, plan, ()), "missing")
    for payload in (0, 33, -1, True):
        wrong = replace(demand, requests=(geometry.Request(1, payload),))
        refused(lambda wrong=wrong: geometry.compare(plan, plan, (wrong,)), "payload")
    wrong = replace(demand, requests=(geometry.Request(2, 4),))
    refused(lambda: geometry.compare(plan, plan, (wrong,)), "class")
    wrong = replace(demand, holds=(geometry.Hold(63, 1, "retained"),))
    refused(lambda: geometry.compare(plan, plan, (wrong,)), "held extent")
    crossing = replace(demand, holds=(geometry.Hold(79, 2, "retained"),))
    refused(lambda: geometry.compare(plan, plan, (crossing,)), "retain held extent")
    wrong = replace(demand, holds=(geometry.Hold(64, 16, "live", 0),
                                  geometry.Hold(72, 8, "retained")))
    refused(lambda: geometry.compare(plan, plan, (wrong,)), "overlapping held extents")
    wrong = replace(demand, holds=(geometry.Hold(64, 16, "live", 1),))
    refused(lambda: geometry.compare(plan, plan, (wrong,)), "live extent class")
    refused(lambda: geometry.packed(plan, ()), "class order")
    refused(lambda: geometry.packed(plan, (2,)), "class")


def shared_granule_and_exact_length_checks() -> None:
    seed = pool.fixture().plan
    tiny = replace(seed, classes=(pool.SizeClass(2, 2),), slots=((64, 0), (72, 0)))
    demand = geometry.Snapshot("two", (), (geometry.Request(0, 2), geometry.Request(0, 2)))
    packed = geometry.packed(tiny, (0, 0))
    ensure(packed.slots == tiny.slots, "packing must retain distinct revocation granules")
    shared = replace(tiny, slots=((64, 0), (66, 0)))
    refused(lambda: geometry.compare(tiny, shared, (demand,)), "share a revocation granule")
    inexact = replace(seed, span=512, quarantine_allowance=512,
                      classes=(pool.SizeClass(129, 2),), slots=((64, 0),))
    refused(lambda: geometry.compare(inexact, inexact, (demand,)), "exactly representable")


def preserves_bounds() -> None:
    plan = pool.fixture().plan
    demand = geometry.Snapshot("many", (), (geometry.Request(0, 1),))
    refused(lambda: geometry.compare(plan, plan, tuple(
        replace(demand, name=str(i)) for i in range(geometry.MAX_SNAPSHOTS + 1))), "excessive")
    too_many = replace(demand, requests=demand.requests * (geometry.MAX_REQUESTS + 1))
    refused(lambda: geometry.compare(plan, plan, (too_many,)), "bounds")
    refused(lambda: geometry.packed(plan, (0,) * (geometry.MAX_SLOTS + 1)), "class order")


def small_snapshot_oracle() -> None:
    plan = pool.fixture().plan
    fragments = ((), (65,), (87,), (127,), (64, 65, 79), (80, 95, 96, 127))
    for retained, count0, count1 in product(fragments, range(4), range(3)):
        holds = tuple(geometry.Hold(address, 1, "retained") for address in retained)
        requests = tuple(geometry.Request(cls, (11, 25)[cls] + i) for i in range(3)
                         for cls, count in enumerate((count0, count1)) if i < count)
        snapshot = geometry.Snapshot("finite", holds, requests)
        result = geometry.compare(plan, plan, (snapshot,))
        bytes_used: set[int] = set()
        for base, cls in plan.slots:
            bytes_used.update(range(base, base + plan.classes[cls].length))
        first, end = plan.base, max(bytes_used) + 1
        ensure(result.candidate.reserved_span == end - first
               and result.candidate.gap_bytes == len(set(range(first, end)) - bytes_used)
               and result.candidate.slot_bytes == len(bytes_used), "byte oracle disagrees")
        for row in result.candidate.snapshots[0]:
            demand = [r for r in requests if r.cls == row.cls]
            slot_granules = [{address // rev.GRANULE
                              for address in range(base, base + plan.classes[cls].length)}
                             for base, cls in plan.slots if cls == row.cls]
            available = sum(all(address // rev.GRANULE not in keys for address in retained)
                            for keys in slot_granules)
            fit = min(len(demand), available)
            ensure(row == geometry.ClassResult(row.cls, len(slot_granules),
                                               len(slot_granules) - available, len(demand),
                                               fit, len(demand) - fit,
                                               sum(plan.classes[row.cls].length - r.payload
                                                   for r in demand[:fit])),
                   "granule/counting oracle disagrees")


def cases() -> list[Case]:
    return [Case(fn.__name__, fn) for fn in (
        alternating_class_demand,
        partly_live_slab,
        illegal_base_fragmentation,
        full_extent_with_retained_granule,
        legal_span_improvement,
        reject_unmatched_or_unsupported_layouts,
        shared_granule_and_exact_length_checks,
        preserves_bounds,
        small_snapshot_oracle,
    )]
