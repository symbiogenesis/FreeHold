# SPDX-License-Identifier: Apache-2.0
"""Offline, fixed-slot replay of prepared stock against host eager allocation.

The standing observations come from the host pool. Preparation actions are a
declared comparison schedule, not measured time or a replacement allocator.
Work is charged in zeroed bytes; common grant and sweep work is not measured.
"""

from dataclasses import dataclass
from typing import Literal

from vos import elastic_pool as pool

MAX_SLOTS = 64
MAX_CLASSES = 16
MAX_STEPS = 512


class StockError(ValueError):
    """The supplied observations or preparation schedule cannot be replayed."""


@dataclass(frozen=True)
class Action:
    before: int  # original history index, or len(history) for its final boundary
    kind: Literal["prepare", "publish", "frame", "reset"]
    base: int | None = None
    count: int = 0  # zero bytes for prepare only


@dataclass(frozen=True)
class RequestResult:
    position: int
    cls: int
    base: int
    ready_before: int
    eager_bytes: int
    prepared_bytes: int | None  # None: unsupported request, no fallback
    eager_in_budget: bool
    prepared_in_budget: bool


@dataclass(frozen=True)
class ClassResult:
    cls: int
    assigned_slots: int
    assigned_bytes: int
    minimum_ready_at_request: int | None
    publications: int
    consumed: int
    discarded: int
    final_ready: int
    peak_preparing_bytes: int  # full backing of slots with unfinished publication


@dataclass(frozen=True)
class Comparison:
    reserved_bytes: int
    frame_work: tuple[int, ...]
    requests: tuple[RequestResult, ...]
    classes: tuple[ClassResult, ...]

    @property
    def eager_supported(self) -> bool:
        return bool(self.requests) and all(r.eager_in_budget for r in self.requests)

    @property
    def prepared_supported(self) -> bool:
        return bool(self.requests) and all(r.prepared_in_budget for r in self.requests)


@dataclass(slots=True)
class _Slot:
    cls: int
    length: int
    phase: pool.Phase = "free"
    zeroed: int = 0
    ready: bool = False


_TRANSITIONS: dict[str, tuple[pool.Phase, pool.Phase]] = {
    "BarrierDone": ("pending", "barrier"),
    "SweepBegin": ("barrier", "sweeping"),
    "SweepEnd": ("sweeping", "free"),
}


def _nat(value: object) -> bool:
    return type(value) is int and value >= 0


def compare(plan: pool.Plan, history: tuple[pool.Event, ...], actions: tuple[Action, ...],
            *, background_bytes: int, request_bytes: int,
            eager_fallback: bool = False) -> Comparison:
    """Replay both arms on the standing grant placements and lifecycle.

    A Zero/Grant pair is one atomic request boundary. Preparation can precede
    it but not occur between its two observations. A miss is recorded even if
    some other slot of that class was ready; moving a grant would change its
    later observed retirement. After a miss the remaining lifecycle is still
    the standing counterfactual, not an executed prepared-stock grant.
    """
    if (len(plan.slots) > MAX_SLOTS or len(plan.classes) > MAX_CLASSES
            or len(history) > MAX_STEPS or len(actions) > MAX_STEPS):
        raise StockError("comparison exceeds finite bounds")
    try:
        plan.validate()
    except pool.PoolError as exc:
        raise StockError(str(exc)) from exc
    if not _nat(background_bytes) or not _nat(request_bytes) or type(eager_fallback) is not bool:
        raise StockError("invalid work budget")
    slots = {base: _Slot(cls, plan.classes[cls].length) for base, cls in plan.slots}
    classes = range(len(plan.classes))
    assigned = [0] * len(classes)
    for slot in slots.values():
        assigned[slot.cls] += 1
    publications = [0] * len(classes)
    consumed = [0] * len(classes)
    discarded = [0] * len(classes)
    peaks = [0] * len(classes)
    minimum: list[int | None] = [None] * len(classes)
    requests: list[RequestResult] = []
    frame_work = [0]
    position = cursor = 0
    previous = 0
    for action in actions:
        if not _nat(action.before) or not previous <= action.before <= len(history):
            raise StockError("preparation actions out of history order")
        previous = action.before

    def ready_count(cls: int) -> int:
        return publications[cls] - consumed[cls] - discarded[cls]

    def account() -> None:
        # Check the ledger against the actual backing after every prefix.
        ready = [0] * len(classes)
        preparing = [0] * len(classes)
        for slot in slots.values():
            if slot.ready:
                ready[slot.cls] += 1
            elif slot.zeroed:
                preparing[slot.cls] += slot.length
        for cls in classes:
            if ready[cls] != ready_count(cls):
                raise StockError("prefix stock accounting mismatch")
            peaks[cls] = max(peaks[cls], preparing[cls])

    def perform(action: Action) -> None:
        if not _nat(action.count):
            raise StockError("invalid work charge")
        if action.kind in ("frame", "reset"):
            if action.base is not None or action.count:
                raise StockError("unexpected frame/reset operands")
            if action.kind == "frame":
                # Carry partially prepared backing into the next frame.
                frame_work.append(0)
            else:
                # A comparison reset provides no new retirement evidence.
                for slot in slots.values():
                    discarded[slot.cls] += int(slot.ready)
                    slot.zeroed, slot.ready = 0, False
        elif action.kind in ("prepare", "publish"):
            if action.base is None or not _nat(action.base) or action.base not in slots:
                raise StockError("preparation outside fixed slot table")
            slot = slots[action.base]
            if slot.phase != "free" or slot.ready:
                raise StockError("preparation requires reusable unpublished backing")
            if action.kind == "prepare":
                if not 0 < action.count <= slot.length - slot.zeroed:
                    raise StockError("preparation outside slot extent")
                if frame_work[-1] + action.count > background_bytes:
                    raise StockError("background preparation exceeds frame budget")
                slot.zeroed += action.count
                frame_work[-1] += action.count
            else:
                if action.count or slot.zeroed != slot.length:
                    raise StockError("publication requires complete zeroing")
                publications[slot.cls] += 1
                slot.ready = True
        else:
            raise StockError("unknown preparation action")
        account()

    def operands(index: int, kind: str, count: int) -> tuple[int, ...]:
        name, args = history[index]
        if name != kind or len(args) != count or not all(_nat(a) for a in args):
            raise StockError(f"invalid {kind} observation at {index}")
        return args

    def at_base(base: int) -> _Slot:
        if base not in slots:
            raise StockError("observation outside fixed slot table")
        return slots[base]

    while position <= len(history):
        if cursor < len(actions) and actions[cursor].before < position:
            raise StockError("action inside atomic Zero/Grant request")
        while cursor < len(actions) and actions[cursor].before == position:
            perform(actions[cursor])
            cursor += 1
        if position == len(history):
            break
        kind, _ = history[position]
        if kind == "Zero":
            base, length = operands(position, "Zero", 2)
            if position + 1 == len(history):
                raise StockError("zero without paired grant")
            _, cls, grant_base, bound_base, bound_length = operands(position + 1, "Grant", 5)
            slot = at_base(base)
            if (slot.phase != "free" or cls != slot.cls or length != slot.length
                    or grant_base != base or bound_base != base or bound_length != length):
                raise StockError("grant disagrees with reusable fixed slot and zero extent")
            stock = ready_count(cls)
            old_min = minimum[cls]
            minimum[cls] = stock if old_min is None else min(stock, old_min)
            charged: int | None = 0 if slot.ready else (length if eager_fallback else None)
            requests.append(RequestResult(position, cls, base, stock, length, charged,
                                          length <= request_bytes,
                                          charged is not None and charged <= request_bytes))
            consumed[cls] += int(slot.ready)
            # An eager fallback is charged the full extent, even after partial
            # background work. A refused prepared arm cannot claim this grant.
            slot.phase, slot.zeroed, slot.ready = "live", 0, False
            position += 2
        elif kind == "Write":
            address, value = operands(position, kind, 2)
            if value >= 256 or not any(base <= address < base + slot.length and slot.phase == "live"
                                       for base, slot in slots.items()):
                raise StockError("write outside live standing extent")
            position += 1
        elif kind == "Release":
            base, cls = operands(position, kind, 2)
            slot = at_base(base)
            if slot.phase != "live" or slot.cls != cls:
                raise StockError("retirement of non-live or wrong-class slot")
            slot.phase = "pending"
            position += 1
        elif isinstance(kind, str) and kind in _TRANSITIONS:
            operands(position, kind, 0)
            source, target = _TRANSITIONS[kind]
            if kind == "SweepBegin" and any(s.phase == "sweeping" for s in slots.values()):
                raise StockError("invalid retirement phase observation")
            changed = False
            for slot in slots.values():
                if slot.phase == source:
                    slot.phase = target
                    changed = True
            if not changed:
                raise StockError("invalid retirement phase observation")
            position += 1
        else:
            raise StockError(f"unpaired or unknown observation: {kind}")
        account()

    return Comparison(plan.span, tuple(frame_work), tuple(requests), tuple(
        ClassResult(cls, assigned[cls], assigned[cls] * plan.classes[cls].length,
                    minimum[cls], publications[cls], consumed[cls], discarded[cls],
                    ready_count(cls), peaks[cls]) for cls in classes))
