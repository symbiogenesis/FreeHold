# SPDX-License-Identifier: Apache-2.0
"""[Batched publication and rearming](../../docs/implementation/contracts/production-admission.md#batches-and-interrupt-requests-in-the-installed-copy-service)
under sequentially consistent header operations and synthetic data grants.
"""

from collections import Counter
from dataclasses import replace
from itertools import pairwise
from typing import TYPE_CHECKING, override

from vos import copy_activation, copy_service
from vos import tal_copy_flow as flow
from vos import tal_copy_schedule as schedule

if TYPE_CHECKING:
    from collections.abc import Iterator

_INIT, _SUBMIT, _TAKE = copy_activation.CALLS
_DEFAULT = "vos_copy_init"
_SLEEP = "vos_copy_prepare_sleep"
_BATCH = "vos_copy_submit_batch"
_NOTIFY = "vos_copy_notify"
_POLL = "vos_copy_poll"
_EXTRA = {_DEFAULT: {10: "ring"}, _SLEEP: {10: "ring"},
          _BATCH: {10: "ring", 11: "inputs", 13: "results", 14: "signals"},
          _NOTIFY: {10: "send"}, _POLL: {10: "pending"}}


class _Adapters(flow.Machine):
    """The synthetic request array may contain tagged source pointers."""

    @override
    def _parameters(self, name: str) -> dict[int, str]:
        return _EXTRA[name] if name in _EXTRA else super()._parameters(name)

    @override
    def _external(self, name: str, role: str, offset: int, op: str, width: int) -> bool:
        if name == _SLEEP:
            if role != "ring" or {0: "lbu", 1: "lbu", 4: "sw"}.get(offset) != op:
                raise ValueError("unexpected arm or recheck")
            return False
        if name in (_NOTIFY, _POLL):
            if offset or (role, op) != (("send", "sd") if name == _NOTIFY else ("pending", "ld")):
                raise ValueError("unexpected device access")
            return False
        if name == _BATCH:
            if role == "inputs":
                if {0: "lwu", 4: "lwu", 8: "lwu", 16: "lc", 24: "ld", 32: "ld"}.get(offset % 40) != op:
                    raise ValueError("unexpected request field")
                return False
            if role in ("results", "signals") and op == "sw":
                return False
            name = _SUBMIT
        return super()._external(_INIT if name == _DEFAULT else name, role, offset, op, width)


type Device = tuple[int, int, int]
type Requests = tuple[int | None, int | None]


def adapters(trial: schedule.Trial, device: Device) -> schedule.Trial:
    """Keep the ring and stack locations. Place disjoint synthetic arrays."""
    send, pending, _ = device
    config = trial.config
    template = trial.machine
    grants = template.grants.copy()
    for role, base, size, permission in (
        ("inputs", 1 << 20, config.batch * 40, 9), ("results", 2 << 20, config.batch * 4, 2),
        ("signals", 3 << 20, config.batch * 4, 2), ("payload", 4 << 20, config.batch, 1),
        ("send", send, 8, 2), ("pending", pending, 8, 1),
    ):
        grants[role] = replace(grants["payload"], cursor=base, base=base, size=size, permissions=permission)
    regions = [(g.base, g.base + g.size) for g in grants.values()]
    regions.append((min(template.code), max(template.code) + 4))
    if (send % 8 or pending % 8 or any(a[1] > b[0] for a, b in pairwise(sorted(regions)))
            or any(start < 0 or end > 1 << 36 for start, end in regions)):
        raise ValueError("invalid or aliased adapter grants")
    return replace(trial, machine=_Adapters(template.code, grants, config.maximum, config.capacity))


type Order = tuple[str, ...]


def _orders(capacity: int, initial: tuple[int, ...], requests: Requests) -> Iterator[Order]:
    """Expand each conditional arm only at the read that decides it."""
    def visit(queue: tuple[int, ...], order: Order, producer: Order, consumer: Order) -> Iterator[Order]:
        if not producer and not consumer:
            yield order
        if producer:
            event = producer[0]
            rest = producer[1:]
            updated = queue
            if event in ("tail", "publish"):
                request = requests[order.count("head") - 1]
                if event == "tail":
                    if request is not None and len(queue) < capacity and request not in queue:
                        rest = ("publish", "exchange", *rest)
                elif request is not None:
                    updated = (*queue, request)
            yield from visit(updated, (*order, event), rest, consumer)
        if consumer:
            event = consumer[0]
            rest = consumer[1:]
            if event == "read" and queue:
                rest = ("sample", "release", "arm", "recheck", "last")
            yield from visit(queue[1:] if event == "release" else queue,
                             (*order, event), producer, rest)

    yield from visit(initial, (), ("head", "tail") * 2, ("read", "sample", "arm", "recheck", "last"))


def _groups(orders: Iterator[Order]) -> Iterator[tuple[Order, int]]:
    """Keep each endpoint's path and the order of conflicting shared accesses.

    Only the producer writes the head, only the consumer writes the tail.
    Include both exchanges even if their returned signals coincide.
    """
    classes: dict[tuple[Order, ...], tuple[Order, int]] = {}
    fields = ({"head", "tail", "publish", "exchange"}, {"publish", "read", "recheck"},
              {"tail", "release"}, {"exchange", "arm"})
    for order in orders:
        key = tuple(tuple(e for e in order if e in field) for field in fields)
        representative, count = classes.get(key, (order, 0))
        classes[key] = representative, count + 1
    yield from classes.values()


def _prepare(trial: schedule.Trial, count: int, armed: int, requests: Requests) -> tuple[flow._Cells, list[schedule._Item]]:
    cursor = trial.config.span - 1
    cells, queue = schedule._initial(trial, cursor, count, armed)
    for i, request in enumerate(requests):
        address = trial.base("inputs") + i * 40
        cells[address] = 4, trial.config.generation if request is not None else 0
        cells[address + 4] = 4, request if request is not None else 0
        cells[address + 8] = 4, 0
        cells[address + 16] = 8, flow._Address("payload", i)
        cells[address + 24] = 8, 1
        cells[address + 32] = 8, 1
        cells[trial.base("payload") + i] = 1, flow.Byte(-1 - i)
        if count + i < trial.config.capacity:
            slot = trial.slot(cursor + count + i)
            cells[slot] = 4, copy_service.STATES.index("Free")
            cells[slot + 4] = 4, 0
    return cells, queue


def _notify(trial: schedule.Trial, identity: int, signals: list[int]) -> None:
    """Model the interrupt file separately, using only the observed ordered writes."""
    send, pending = trial.base("send"), trial.base("pending")
    cells = trial.machine.cells
    fences = [(0, 15, 15), (1, 15, 15)]
    unrelated = 1 << 1
    bits = unrelated
    for signal in signals:
        call = trial.call(_NOTIFY, {11: identity, 12: signal})
        if (call.result != 1 or call.effects != ([("W", send, 8, identity)] if signal else [])
                or call.fences != (fences if signal else [])):
            raise ValueError("wrong batched notification store")
        if call.effects:
            bits |= 1 << identity
    cells[pending] = 8, bits
    for selected, expected in ((identity, int(any(signals))), (1, 1)):
        poll = trial.call(_POLL, {11: selected})
        if (poll.result != expected or poll.effects != [("R", pending, 8, bits)]
                or poll.fences != fences or cells[pending] != (8, bits)):
            raise ValueError("wrong pending bit after batch notification")


def _check_batch(trial: schedule.Trial, batch: flow.Run, requests: Requests,
                 scans: list[list[flow.Effect]], accepted: list[bool], signals: list[int]) -> None:
    """Check one fenced snapshot per item and the caller's two distinct output vectors."""
    cells = trial.machine.cells
    ring = trial.base("ring")
    data = trial.base("payload")
    start = 0
    fences = []
    for i, (request, scan, ok, signal) in enumerate(zip(requests, scans, accepted, signals, strict=True)):
        address = trial.base("inputs") + 40 * i
        # The tagged source is checked by the decoded batch adapter. The
        # external scalar trace covers the other five fields.
        inputs: list[flow.Effect] = [
            ("R", address, 4, 0 if request is None else trial.config.generation),
            ("R", address + 4, 4, 0 if request is None else request),
            ("R", address + 8, 4, 0), ("R", address + 24, 8, 1), ("R", address + 32, 8, 1)]
        if batch.effects[start:start + len(inputs) + len(scan)] != inputs + scan:
            raise ValueError("wrong batch fields or acquired scan")
        start += len(inputs)
        fences.extend((n, 3, 3) for n in (start, start + 2))
        start += len(scan)
        if ok:
            # Publication, exchange, then the two result words. The nested
            # call writes the signal into private stack memory.
            slot = trial.slot(flow._public(scan[0][3], "head"))
            end = next((n for n in range(start, len(batch.effects))
                        if batch.effects[n][:2] == ("W", ring)), -1)
            if end < start:
                raise ValueError("missing batched publication")
            for effect in batch.effects[start:end]:
                kind, at, _, _ = effect
                if (not slot <= at < slot + 24 + trial.config.maximum
                        and not (kind == "R" and at == data + i)):
                    raise ValueError("batch accessed another slot or source")
            if ([e for e in batch.effects[start:end] if data <= e[1] < data + trial.config.batch]
                    != [("R", data + i, 1, flow.Byte(-1 - i))]):
                raise ValueError("batch did not stage the matching byte once")
            fences.extend((n, 3, 3) for n in (end, end + 1, end + 3))
            start = end + 3
        result_at, signal_at = trial.base("results") + 4 * i, trial.base("signals") + 4 * i
        if (batch.effects[start:start + 2] != [("W", result_at, 4, int(ok)), ("W", signal_at, 4, signal)]
                or cells.get(result_at) != (4, int(ok)) or cells.get(signal_at) != (4, signal)):
            raise ValueError("wrong per-item batch result or signal")
        start += 2
    if batch.result != 1 or start != len(batch.effects) or batch.fences != fences:
        raise ValueError("wrong batch result, extra access or missing fence")


def _replay(producer: schedule.Trial, consumer: schedule.Trial, order: Order, initial: list[schedule._Item],
            requests: Requests, armed: int, identity: int) -> tuple[str, int, bool, bool]:
    """Drive the decoded endpoints, comparing each shared access to the FIFO."""
    ring, config = producer.base("ring"), producer.config
    cursor = config.span - 1
    head, tail = (cursor + len(initial)) % config.span, cursor
    queue = initial.copy()
    batch, take, sleep = flow.Run(), flow.Run(), flow.Run()
    stream = producer.steps(_BATCH, {12: len(requests)}, batch)
    p = (access for access in stream if access[0][1] in (ring, ring + 1, ring + 4))
    c = schedule._header(consumer, ((_TAKE, {12: 1}, take), (_SLEEP, {}, sleep)), cursor, "release" in order)
    accepted: list[bool] = []
    scans: list[list[flow.Effect]] = []
    signals = [0, 0]
    delivered = None
    checked = i = -1
    for event in order:
        expected: flow.Access
        match event:
            case "head" | "read" | "recheck":
                if event == "recheck":
                    checked = head
                if event == "head":
                    i += 1
                expected = (("R", ring, 1, head),)
            case "tail" | "sample" | "last":
                expected = (("R", ring + 1, 1, tail),)
                if event == "tail":
                    request = requests[i]
                    if request is None:
                        scans.append([("R", ring, 1, head), ("R", ring + 1, 1, tail),
                                      ("R", ring + 8, 4, config.generation)])
                        accepted.append(False)
                    else:
                        ok = len(queue) < config.capacity and all(item[0] != request for item in queue)
                        scans.append(schedule._scan(producer, head, tail, queue, request, ok))
                        accepted.append(ok)
            case "publish":
                request = requests[i]
                if request is None or not accepted[i]:
                    raise ValueError("infeasible batch publication")
                queue.append((request, flow.Byte(-1 - i)))
                head = (head + 1) % config.span
                expected = (("W", ring, 1, head),)
            case "exchange":
                signals[i], armed = armed, 0
                expected = (("R", ring + 4, 4, signals[i]), ("W", ring + 4, 4, 0))
            case "release":
                delivered = queue.pop(0)
                tail = (tail + 1) % config.span
                expected = (("W", ring + 1, 1, tail),)
            case "arm":
                armed = 1
                expected = (("W", ring + 4, 4, 1),)
            case _:
                raise ValueError("unknown batch event")
        actor = p if event in ("head", "tail", "publish", "exchange") else c
        if next(actor, None) != expected:
            raise ValueError(f"wrong batch access at {event} in {order}")
    if next(p, None) is not None or next(c, None) is not None:
        raise ValueError("extra batch header access")
    if delivered is None:
        consumer.empty(take, cursor)
    else:
        consumer.delivery(take, delivered[0], (delivered[1],))
    consumer.arm(sleep, checked, tail)
    _check_batch(producer, batch, requests, scans, accepted, signals)
    for index, (request_id, byte) in enumerate(queue):
        slot = producer.slot(tail + index)
        if any(producer.machine.cells.get(slot + offset) != value for offset, value in (
                (0, (4, copy_service.STATES.index("Submitted"))), (4, (4, 0)), (8, (4, 1)),
                (12, (4, request_id)), (16, (8, 1)), (24, (1, byte)))):
            raise ValueError("wrong queue after overlapping batch")
    _notify(producer, identity, signals)
    pending = bool(queue and sleep.result)
    if pending and not any(signals):
        raise ValueError("batch missed both recheck and notification")
    outcome = "_then_".join("success" if ok else "refusal" for ok in accepted)
    return outcome, sum(signals), pending, delivered is not None


def _actors(trial: schedule.Trial, device: Device) -> tuple[schedule.Trial, schedule.Trial]:
    if (device[2] < 3 or device[2] > 64 or trial.config.batch < 2 or trial.config.generation == 0
            or not trial.config.payloads or trial.config.payloads[0] < 1):
        raise ValueError("batch trial needs two entries, a byte payload and two interrupt identities")
    producer, consumer = schedule._actors(trial)
    if producer.bounds[_BATCH]["stack_bytes"] > producer.machine.grants["service_stack"].size:
        raise ValueError("batch requires a larger private frame")
    return adapters(producer, device), consumer


def compare(trial: schedule.Trial, device: Device) -> dict[str, int]:
    """Count feasible orders separately from the representatives executed."""
    producer, consumer = _actors(trial, device)
    capacity = trial.config.capacity
    oldest = schedule._ID
    fresh = oldest + capacity
    cases: tuple[tuple[int, Requests], ...] = (
        (0, (fresh, fresh + 1)), (0, (fresh, fresh)), (0, (None, fresh)), (0, (fresh, None)),
        (1, (oldest, oldest)), (2, (oldest + 1, fresh)), (capacity - 1, (fresh, fresh + 1)),
        (capacity, (oldest, fresh)))
    result: Counter[str] = Counter()
    for count, requests in cases:
        groups = tuple(_groups(_orders(capacity, tuple(range(oldest, oldest + count)), requests)))
        for armed in (0, 1):
            cells, queue = _prepare(producer, count, armed, requests)
            for order, weight in groups:
                producer.machine.cells = consumer.machine.cells = cells.copy()
                outcome, signals, pending, taken = _replay(
                    producer, consumer, order, queue, requests, armed, device[2] - 1)
                result["orders"] += weight
                result["representatives"] += 1
                result[outcome] += weight
                result["notification_stores"] += weight * signals
                result["both_signalled"] += weight * (signals == 2)
                result["pending_at_sleep"] += weight * pending
                result["delivered"] += weight * taken
    return dict(result)
