# SPDX-License-Identifier: Apache-2.0
"""Bounded [overlapping calls](../../docs/implementation/contracts/production-admission.md#overlapping-publication-consumption-and-sleep)
on the decoded copy product. The synthetic consumer has its own private stack.
"""

from collections import Counter
from dataclasses import dataclass, replace
from itertools import combinations, product
from typing import TYPE_CHECKING, override

from vos import copy_activation, copy_authority, copy_service
from vos import tal_copy_flow as flow

if TYPE_CHECKING:
    from collections.abc import Iterator


_INIT, _SUBMIT, _TAKE = copy_activation.CALLS
_SLEEP = "vos_copy_prepare_sleep"
_ID = 0x80000001
_NEW = flow.Byte(-1)
type _Bounds = dict[str, dict[str, int]]
type _Item = tuple[int, flow.Byte]


class _Endpoint(flow.Machine):
    @override
    def _parameters(self, name: str) -> dict[int, str]:
        if name == _SLEEP:
            return {10: "ring"}
        return super()._parameters(name)

    @override
    def _external(self, name: str, role: str, offset: int, op: str, width: int) -> bool:
        if name == _SLEEP and (role != "ring" or offset not in (0, 1, 4)):
            raise ValueError("sleep touched an unrelated field")
        return super()._external(name, role, offset, op, width)


@dataclass(frozen=True)
class Trial:
    machine: flow.Machine
    entries: dict[str, int]
    bounds: _Bounds
    config: copy_service.Config

    def base(self, name: str) -> int:
        return self.machine.grants[name].base

    def slot(self, cursor: int) -> int:
        return self.base("ring") + 16 + (cursor % self.config.capacity) * (24 + self.config.maximum)

    def call(self, name: str, args: dict[int, int]) -> flow.Run:
        limit = self.bounds[name]
        return self.machine.call(name, self.entries[name], args, limit["instructions"], limit["stack_bytes"])

    def steps(self, name: str, args: dict[int, int], run: flow.Run) -> Iterator[flow.Access]:
        limit = self.bounds[name]
        return self.machine.accesses(name, self.entries[name], args, limit["instructions"], limit["stack_bytes"], run)

    def submit(self, length: int, generation: int) -> dict[int, int]:
        return {11: generation, 12: _ID, 13: 0, 15: length, 16: length}

    def delivery(self, run: flow.Run, request: int, payload: tuple[flow.Byte, ...]) -> None:
        writes: list[flow.Effect] = [("W", self.base("destination") + i, 1, b) for i, b in enumerate(payload)]
        writes.extend([("W", self.base("length"), 8, len(payload)), ("W", self.base("request"), 4, request)])
        ring = self.base("ring")
        end = ring + self.machine.grants["ring"].size
        if run.result != 1 or [e for e in run.effects if e[0] == "W" and not ring <= e[1] < end] != writes:
            raise ValueError("incorrect copy delivery")
        flow._ordering(_TAKE, run, ring)

    def empty(self, run: flow.Run, cursor: int) -> None:
        ring = self.base("ring")
        if (run.result != 0 or run.effects != [("R", ring, 1, cursor), ("R", ring + 1, 1, cursor)]
                or run.fences != [(0, 3, 3), (2, 3, 3)]):
            raise ValueError("empty take did not refuse cleanly")

    def arm(self, run: flow.Run, head: int, tail: int) -> None:
        ring = self.base("ring")
        if (run.result != int(head == tail) or run.effects != [
                ("W", ring + 4, 4, 1), ("R", ring, 1, head), ("R", ring + 1, 1, tail)]
                or run.fences != [(0, 3, 3), (1, 3, 3), (3, 3, 3)]):
            raise ValueError("incorrect arm, fence or recheck decision")


def _orders(full: bool) -> Iterator[tuple[str, ...]]:
    """Merge two programs, retaining exactly the feasible conditional stores.

    A full producer needs the new tail at its second load. An empty
    consumer needs the new head at its first. No other thread writes
    either cursor. The armed word affects the result but never the path.
    """
    for publish, consume in ((True, True), (not full, full)):
        producer = ("head", "tail") + (("publish", "exchange") if publish else ())
        consumer = ("read", "sample") + (("release",) if consume else ()) + ("arm", "recheck", "last")
        indices = range(len(producer) + len(consumer))
        for positions in combinations(indices, len(producer)):
            p, c = iter(producer), iter(consumer)
            order = tuple(next(p) if i in positions else next(c) for i in indices)
            if full:
                feasible = publish == (order.index("release") < order.index("tail"))
            else:
                feasible = consume == (order.index("publish") < order.index("read"))
            if feasible:
                yield order


def _classes(full: bool) -> Iterator[tuple[tuple[str, ...], int]]:
    """Only commute accesses to distinct words between endpoints.

    Per-word projections preserve the two loads in each snapshot,
    every read/write conflict and both release/acquire handoffs.
    The interpreter checks the projections as well as slot ownership.
    """
    fields = ({"head", "publish", "read", "recheck"}, {"tail", "sample", "release", "last"}, {"arm", "exchange"})
    groups: dict[tuple[tuple[str, ...], ...], list[tuple[str, ...]]] = {}
    for order in _orders(full):
        key = tuple(tuple(e for e in order if e in field) for field in fields)
        groups.setdefault(key, []).append(order)
    for orders in groups.values():
        yield orders[0], len(orders)


def _initial(trial: Trial, cursor: int, full: bool, armed: int) -> tuple[flow._Cells, list[_Item]]:
    config = trial.config
    count = config.capacity if full else 0
    ring = trial.base("ring")
    cells: flow._Cells = {
        ring: (1, (cursor + count) % config.span), ring + 1: (1, cursor), ring + 4: (4, armed),
        ring + 8: (4, config.generation), trial.base("payload"): (1, _NEW),
    }
    queue: list[_Item] = []
    for i in range(count or 1):
        slot = trial.slot(cursor + i)
        if full:
            queue.append((_ID + i, flow.Byte(i)))
            cells[slot + 24] = 1, flow.Byte(i)
        cells[slot] = 4, copy_service.STATES.index("Submitted" if full else "Free")
        cells[slot + 4] = 4, 0
        cells[slot + 8] = 4, int(full)
        cells[slot + 12] = 4, _ID + i if full else 0
        cells[slot + 16] = 8, int(full)
    return cells, queue


def _header(trial: Trial, calls: tuple[tuple[str, dict[int, int], flow.Run], ...],
            cursor: int, owns: bool) -> Iterator[flow.Access]:
    """Private work between synchronization points runs to the next shared access.

    The only shared slot is handed off at the cursor store. Require all
    ordinary slot accesses inside the acquired interval. The opposite
    endpoint cannot access that slot before observing the new cursor.
    """
    ring = trial.base("ring")
    for name, args, run in calls:
        count = 0
        for access in trial.steps(name, args, run):
            address = access[0][1]
            if address in (ring, ring + 1, ring + 4):
                count += 1
                yield access
            elif ring + 16 <= address < ring + trial.machine.grants["ring"].size:
                index, field = divmod(address - ring - 16, 24 + trial.config.maximum)
                scan = name == _SUBMIT and field == 12 and access[0][0] == "R"
                if (not owns or count != 2 or (index != cursor % trial.config.capacity and not scan)):
                    raise ValueError("copy slot outside the acquired window")


def _overlap(trial: Trial, consumer: Trial, order: tuple[str, ...], cursor: int,
             initial: list[_Item], armed: int) -> tuple[list[_Item], int, bool, bool]:
    """Read back every shared instruction against a separate FIFO and binary arm."""
    config = trial.config
    ring = trial.base("ring")
    submit, take, sleep = flow.Run(), flow.Run(), flow.Run()
    p = _header(trial, ((_SUBMIT, trial.submit(1, config.generation), submit),), cursor, "publish" in order)
    c = _header(consumer, ((_TAKE, {12: 1}, take), (_SLEEP, {}, sleep)), cursor, "release" in order)
    queue = initial.copy()
    head, tail = (cursor + len(queue)) % config.span, cursor
    signal = checked = 0
    delivered: _Item | None = None
    for event in order:
        expected: flow.Access
        stream = p if event in ("head", "tail", "publish", "exchange") else c
        match event:
            case "head" | "read" | "recheck":
                expected = (("R", ring, 1, head),)
                if event == "recheck":
                    checked = head
            case "tail" | "sample" | "last":
                expected = (("R", ring + 1, 1, tail),)
            case "publish":
                queue.append((_ID, _NEW))
                head = (head + 1) % config.span
                expected = (("W", ring, 1, head),)
            case "release":
                delivered = queue.pop(0)
                tail = (tail + 1) % config.span
                expected = (("W", ring + 1, 1, tail),)
            case "arm":
                armed = 1
                expected = (("W", ring + 4, 4, armed),)
            case "exchange":
                signal, armed = armed, 0
                expected = (("R", ring + 4, 4, signal), ("W", ring + 4, 4, 0))
            case _:
                raise ValueError("unknown copy event")
        if next(stream, None) != expected:
            raise ValueError(f"wrong shared copy access at {event} in {order}")
    if next(p, None) is not None or next(c, None) is not None:
        raise ValueError("extra shared copy access")
    if delivered is None:
        trial.empty(take, cursor)
    else:
        trial.delivery(take, delivered[0], (delivered[1],))
    trial.arm(sleep, checked, tail)
    if "publish" in order:
        flow._ordering(_SUBMIT, submit, ring)
        if submit.result != 1 or submit.effects[-1] != ("W", trial.base("signal"), 4, signal):
            raise ValueError("wrong publication or signal result")
    elif (submit.result != 0 or submit.fences != [(0, 3, 3), (2, 3, 3)]
          or submit.effects != [("R", ring, 1, head), ("R", ring + 1, 1, cursor),
                                ("R", ring + 8, 4, config.generation)]):
        raise ValueError("full submission did not refuse cleanly")
    if queue and sleep.result and not signal:
        raise ValueError("pending copy missed both recheck and signal")
    return queue, tail, bool(signal), bool(sleep.result)


def schedules(trial: Trial) -> dict[str, int]:
    """Replay the finite orders, draining once per distinct terminal state."""
    template = trial.machine
    stack = template.grants["service_stack"]
    half = stack.size // 2
    if half % 16 or any(trial.bounds[n]["stack_bytes"] > half for n in (_SUBMIT, _TAKE, _SLEEP)):
        raise ValueError("copy schedule needs disjoint bounded frames")
    actors = []
    for base in (stack.base, stack.base + half):
        grants = {**template.grants, "service_stack": replace(stack, base=base, cursor=base, size=half)}
        actors.append(replace(trial, machine=_Endpoint(template.code, grants, template.maximum, template.capacity)))
    producer, consumer = actors
    result: Counter[str] = Counter()
    config = trial.config
    for cursor, full, armed in product((config.capacity - 1, config.span - 1), (False, True), (0, 1)):
        initial, items = _initial(trial, cursor, full, armed)
        drained: dict[tuple[int, bool, bool], flow._Cells] = {}
        for order, multiplicity in _classes(full):
            cells = initial.copy()
            producer.machine.cells = consumer.machine.cells = cells
            queue, tail, signal, sleep = _overlap(producer, consumer, order, cursor, items, armed)
            result["representatives"] += 1
            result["orders"] += multiplicity
            result["full_refusals"] += multiplicity * ("publish" not in order)
            result["reused_slots"] += multiplicity * (full and "publish" in order)
            result["immediate_deliveries"] += multiplicity * (not full and not queue)
            result["pending_at_sleep"] += multiplicity * (bool(queue) and sleep)
            result["signals"] += multiplicity * signal
            # The caller may change the source after the submission.
            cells[trial.base("payload")] = 1, flow.Byte(-2)
            key = (len(queue), signal, "exchange" in order and order.index("arm") < order.index("exchange"))
            if key in drained:
                if drained[key] != cells:
                    raise ValueError("equivalent copy schedules left different memory")
                continue
            drained[key] = cells.copy()
            for request, byte in queue:
                run = consumer.call(_TAKE, {12: 1})
                consumer.delivery(run, request, (byte,))
            consumer.empty(consumer.call(_TAKE, {12: 1}), (tail + len(queue)) % config.span)
            result["drains"] += 1
    return dict(result)


_OLD = (flow.Byte(0), flow.Byte(1))
_GUARD = flow.Byte(2)


def _reset(trial: Trial, generation: int) -> None:
    ring = trial.base("ring")
    run = trial.call(_INIT, {11: generation})
    if not generation:
        if run.result or run.effects or run.fences:
            raise ValueError("zero generation changed the ring")
        return
    expected = copy_authority._expected(trial.machine.grants, replace(trial.config, generation=generation))
    if run.result != 1 or run.effects != expected[_INIT]:
        raise ValueError("wrong generation or incomplete slot reset")
    flow._ordering(_INIT, run, ring)


def _prefixes(trial: Trial, cursor: int) -> Iterator[tuple[flow._Cells, bool]]:
    """Fork at each actual external instruction. Never split the armed-word exchange."""
    cells = trial.machine.cells
    ring, slot = trial.base("ring"), trial.slot(cursor)
    generation = trial.config.generation
    _reset(trial, generation)
    cells[ring] = cells[ring + 1] = 1, cursor
    trial.arm(trial.call(_SLEEP, {}), cursor, cursor)
    for i, byte in enumerate(_OLD):
        cells[trial.base("payload") + i] = 1, byte
    for i in range(len(_OLD) + 1):
        cells[trial.base("destination") + i] = 1, _GUARD
    cells[trial.base("signal")] = 4, 99
    visible = False
    yield cells.copy(), visible
    run = flow.Run()
    for access in trial.steps(_SUBMIT, trial.submit(len(_OLD), generation), run):
        if len(run.effects) > 64:
            raise ValueError("two-byte copy exceeds interruption trial budget")
        if access[0][:2] == ("W", ring):
            if (visible or access != (("W", ring, 1, (cursor + 1) % trial.config.span),)
                    or cells[slot] != (4, copy_service.STATES.index("Submitted"))
                    or cells[slot + 12] != (4, _ID) or cells[slot + 16] != (8, len(_OLD))
                    or any(cells.get(slot + 24 + i) != (1, b) for i, b in enumerate(_OLD))):
                raise ValueError("wrong publication at interruption")
            visible = True
        yield cells.copy(), visible
    flow._ordering(_SUBMIT, run, ring)
    if (not visible or run.result != 1 or run.effects[-1] != ("W", trial.base("signal"), 4, 1)
            or cells[ring + 4] != (4, 0)):
        raise ValueError("interrupted submission lacked a complete positive path")


def _recover(trial: Trial, cursor: int, visible: bool, drain: bool) -> None:
    cells = trial.machine.cells
    ring = trial.base("ring")
    destination = trial.base("destination")
    # Withdraw the old input. Neither a saved reply nor the stale
    # generation check may read it again.
    for i in range(len(_OLD)):
        del cells[trial.base("payload") + i]
    if not visible:
        trial.empty(trial.call(_TAKE, {12: len(_OLD)}), cursor)
    elif drain:
        trial.delivery(trial.call(_TAKE, {12: len(_OLD)}), _ID, _OLD)
        trial.empty(trial.call(_TAKE, {12: len(_OLD)}), (cursor + 1) % trial.config.span)
    suffix = [cells[destination + i] for i in range(1, len(_OLD) + 1)]

    old = trial.config.generation
    fresh = old + 1
    _reset(trial, 0)
    _reset(trial, fresh)
    trial.empty(trial.call(_TAKE, {12: len(_OLD)}), 0)
    trial.arm(trial.call(_SLEEP, {}), 0, 0)
    stale = trial.call(_SUBMIT, trial.submit(len(_OLD), old))
    if (stale.result or stale.fences != [(0, 3, 3), (2, 3, 3)]
            or stale.effects != [("R", ring, 1, 0), ("R", ring + 1, 1, 0), ("R", ring + 8, 4, fresh)]):
        raise ValueError("stale submission after copy restart")
    source = trial.base("payload")
    cells[source] = 1, _NEW
    submitted = trial.call(_SUBMIT, trial.submit(1, fresh))
    flow._ordering(_SUBMIT, submitted, ring)
    if (submitted.result != 1 or submitted.effects[-4:] != [
            ("W", ring, 1, 1), ("R", ring + 4, 4, 1), ("W", ring + 4, 4, 0),
            ("W", trial.base("signal"), 4, 1)]):
        raise ValueError("wrong fresh publication after copy restart")
    del cells[source]
    trial.delivery(trial.call(_TAKE, {12: len(_OLD)}), _ID, (_NEW,))
    trial.empty(trial.call(_TAKE, {12: len(_OLD)}), 1)
    if suffix != [cells[destination + i] for i in range(1, len(_OLD) + 1)]:
        raise ValueError("copy restart overwrote the destination suffix")


def restarts(trial: Trial) -> dict[str, int]:
    """Check [quiescent recovery](../../docs/implementation/contracts/production-admission.md#restart-after-partial-publication)
    with synthetic extents for a two-byte old payload and a guard byte.
    """
    config = trial.config
    if not 0 < config.generation < 0xffffffff or not config.payloads or config.payloads[0] < len(_OLD):
        raise ValueError("copy restart needs a successor and two-byte operation")
    template = trial.machine
    grants = template.grants.copy()
    grants["payload"] = replace(grants["payload"], size=len(_OLD))
    grants["destination"] = replace(grants["destination"], size=len(_OLD) + 1)
    result: Counter[str] = Counter()
    for cursor in (0, config.capacity - 1, config.span - 1):
        machine = _Endpoint(template.code, grants, config.maximum, config.capacity)
        # Validate the complete uninterrupted path before forking recovery.
        prefixes = tuple(_prefixes(replace(trial, machine=machine), cursor))
        for cells, visible in prefixes:
            result["visible" if visible else "hidden"] += 1
            for drain in ((False, True) if visible else (False,)):
                _recover(replace(trial, machine=replace(machine, cells=cells.copy())), cursor, visible, drain)
                result["recoveries"] += 1
    return dict(result)
