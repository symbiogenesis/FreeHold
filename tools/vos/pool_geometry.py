# SPDX-License-Identifier: Apache-2.0
"""Bounded offline comparison of immutable elastic-pool geometries.

Reports only snapshot-local capacity, not grants, a runtime allocator, or a
demonstration that the composition meets its schedule or holder obligations.
"""

from dataclasses import dataclass, replace
from math import lcm
from typing import Literal

from vos import elastic_pool as pool
from vos import revocation as rev

MAX_SLOTS = 64
MAX_CLASSES = 16
MAX_SNAPSHOTS = 32
MAX_REQUESTS = 128


class GeometryError(ValueError):
    """A layout or the comparison envelope is unsupported."""


@dataclass(frozen=True)
class Hold:
    base: int
    length: int
    phase: Literal["live", "retained"]
    cls: int | None = None  # live allocations keep their exact class


@dataclass(frozen=True)
class Request:
    cls: int
    payload: int


@dataclass(frozen=True)
class Snapshot:
    name: str
    holds: tuple[Hold, ...]
    requests: tuple[Request, ...]


@dataclass(frozen=True)
class ClassResult:
    cls: int
    slots: int
    blocked: int
    requested: int
    fits: int
    refused: int
    slack_bytes: int


@dataclass(frozen=True)
class LayoutResult:
    reserved_span: int
    slot_bytes: int
    gap_bytes: int
    tail_bytes: int
    snapshots: tuple[tuple[ClassResult, ...], ...]


@dataclass(frozen=True)
class Comparison:
    names: tuple[str, ...]
    standing: LayoutResult
    candidate: LayoutResult
    improves_fixture: bool


def _nat(value: int) -> bool:
    return type(value) is int and value >= 0


def _check_plan(plan: pool.Plan) -> None:
    if len(plan.slots) > MAX_SLOTS or len(plan.classes) > MAX_CLASSES:
        raise GeometryError("layout exceeds comparison bounds")
    try:
        plan.validate()
    except pool.PoolError as exc:
        raise GeometryError(str(exc)) from exc


def _align(value: int, alignment: int) -> int:
    return -(-value // alignment) * alignment


def packed(plan: pool.Plan, classes: tuple[int, ...]) -> pool.Plan:
    """Propose an immutable table for one stated class order, not an optimum."""
    _check_plan(plan)
    if not 0 < len(classes) <= MAX_SLOTS:
        raise GeometryError("unsupported class order")
    slots: list[tuple[int, int]] = []
    cursor = plan.base
    for cls in classes:
        if not _nat(cls) or cls >= len(plan.classes):
            raise GeometryError("unknown class")
        kind = plan.classes[cls]
        base = _align(cursor, lcm(kind.alignment, rev.GRANULE))
        slots.append((base, cls))
        cursor = base + kind.length
    candidate = replace(plan, slots=tuple(slots))
    _check_plan(candidate)
    return candidate


def _check_snapshot(plan: pool.Plan, snapshot: Snapshot) -> None:
    if (type(snapshot.name) is not str or not snapshot.name or len(snapshot.holds) > MAX_SLOTS
            or len(snapshot.requests) > MAX_REQUESTS):
        raise GeometryError("invalid snapshot shape or comparison bounds")
    extents: list[tuple[int, int]] = []
    for hold in snapshot.holds:
        if (not _nat(hold.base) or not _nat(hold.length) or hold.length == 0
                or hold.phase not in ("live", "retained")
                or hold.base < plan.base
                or hold.base + hold.length > plan.base + plan.span):
            raise GeometryError("invalid held extent")
        if hold.phase == "live":
            if (hold.cls is None or not _nat(hold.cls) or hold.cls >= len(plan.classes)
                    or hold.length != plan.classes[hold.cls].length):
                raise GeometryError("invalid live extent class")
        elif hold.cls is not None:
            raise GeometryError("retained fragment must not declare a live class")
        top = hold.base + hold.length
        if any(hold.base < hi and lo < top for lo, hi in extents):
            raise GeometryError("overlapping held extents")
        extents.append((hold.base, top))
    for request in snapshot.requests:
        if (not _nat(request.cls) or request.cls >= len(plan.classes)
                or not _nat(request.payload) or request.payload == 0
                or request.payload > plan.classes[request.cls].length):
            raise GeometryError("unsupported request class or payload")


def _layout(plan: pool.Plan, snapshots: tuple[Snapshot, ...]) -> LayoutResult:
    total = [0] * len(plan.classes)
    span = slot_bytes = 0
    for base, cls in plan.slots:
        length = plan.classes[cls].length
        total[cls] += 1
        slot_bytes += length
        span = max(span, base + length - plan.base)

    rows: list[tuple[ClassResult, ...]] = []
    for snapshot in snapshots:
        # [Plan admission](elastic_pool.py#Plan.validate) separates even the
        # revocation granules. A held fragment can block only its containing
        # slot, and several fragments can block that slot only once.
        held = [False] * len(plan.slots)
        blocked = [0] * len(plan.classes)
        for hold in snapshot.holds:
            for i, (base, cls) in enumerate(plan.slots):
                if hold.phase == "live":
                    # The snapshot already checks the exact class length.
                    if base != hold.base or cls != hold.cls:
                        continue
                elif base > hold.base or hold.base + hold.length > base + plan.classes[cls].length:
                    continue
                if not held[i]:
                    held[i] = True
                    blocked[cls] += 1
                break
            else:
                raise GeometryError("layout does not retain held extent")

        requested = [0] * len(plan.classes)
        slack = [0] * len(plan.classes)
        for request in snapshot.requests:
            cls = request.cls
            if not total[cls]:
                raise GeometryError("layout omits a demanded class")
            requested[cls] += 1
            if requested[cls] <= total[cls] - blocked[cls]:
                slack[cls] += plan.classes[cls].length - request.payload
        classes: list[ClassResult] = []
        for cls, count in enumerate(requested):
            fits = min(count, total[cls] - blocked[cls])
            classes.append(ClassResult(cls, total[cls], blocked[cls], count,
                                       fits, count - fits, slack[cls]))
        rows.append(tuple(classes))
    return LayoutResult(span, slot_bytes, span - slot_bytes, plan.span - span, tuple(rows))


def compare(standing: pool.Plan, candidate: pool.Plan,
            snapshots: tuple[Snapshot, ...]) -> Comparison:
    """Check both layouts and compare the very same finite demand snapshots."""
    for plan in (standing, candidate):
        _check_plan(plan)
    if replace(standing, slots=candidate.slots) != candidate:
        raise GeometryError("comparison changes the pool envelope or class table")
    if not 0 < len(snapshots) <= MAX_SNAPSHOTS:
        raise GeometryError("missing or excessive comparison snapshots")
    for snapshot in snapshots:
        _check_snapshot(standing, snapshot)
    names = tuple(s.name for s in snapshots)
    if len(set(names)) != len(names):
        raise GeometryError("duplicate comparison snapshots")
    before, after = _layout(standing, snapshots), _layout(candidate, snapshots)
    return Comparison(names, before, after, _improves(before, after))


def _improves(before: LayoutResult, after: LayoutResult) -> bool:
    """Require a strict gain with no trade between span and class-local fits."""
    if after.reserved_span > before.reserved_span:
        return False
    improved = after.reserved_span < before.reserved_span
    for old, new in zip(before.snapshots, after.snapshots, strict=True):
        for left, right in zip(old, new, strict=True):
            if right.fits < left.fits:
                return False
            improved |= right.fits > left.fits
    return improved
