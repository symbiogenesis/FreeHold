# SPDX-License-Identifier: Apache-2.0
"""Serial [copy adapter controls](../admission/README.md#payload-flow-on-installed-calls) using synthetic grants."""

from collections import Counter
from dataclasses import replace
from functools import partial
from itertools import combinations, product
from math import comb

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_tal_copy_flow import _inputs
from vos import (
    copy_activation,
    copy_envelope,
    copy_notification,
    copy_replay,
    dialect,
    tal_copy_decode,
    tal_copy_schedule,
)
from vos import tal_copy_batch as batch_replay
from vos import tal_copy_flow as flow

_INIT, _SUBMIT, _TAKE = copy_activation.CALLS
_DEFAULT = "vos_copy_init"
_SLEEP = "vos_copy_prepare_sleep"
_BATCH = "vos_copy_submit_batch"
_NOTIFY = "vos_copy_notify"
_POLL = "vos_copy_poll"


class _Fixture:
    def __init__(self, product: copy_replay._Product, placement: str, text: bytes) -> None:
        trial = tal_copy_schedule.Trial(*_inputs(product, placement, text), product.config)
        self.entries, self.bounds, self.config = trial.entries, trial.bounds, trial.config
        ensure(set(self.entries) == set(copy_envelope.PUBLIC_ENTRIES)
               == set(batch_replay._EXTRA) | set(copy_activation.CALLS), "unexpected public copy entry set")
        device = copy_notification.layout(TOOLS.parent)
        self.identities = device[2]
        self.machine = batch_replay.adapters(trial, device).machine
        self.base = {k: g.base for k, g in self.machine.grants.items()}

    def call(self, name: str, args: dict[int, int]) -> flow.Run:
        limit = self.bounds[name]
        return self.machine.call(name, self.entries[name], args, limit["instructions"], limit["stack_bytes"])

    def arm(self, count: int) -> None:
        ring = self.base["ring"]
        run = self.call(_SLEEP, {})
        if (run.result != int(count == 0) or run.fences != [(0, 3, 3), (1, 3, 3), (3, 3, 3)]
                or run.effects != [("W", ring + 4, 4, 1), ("R", ring, 1, count), ("R", ring + 1, 1, 0)]):
            raise ValueError("incorrect arm and recheck")

    def batch(self, count: int, mixed: bool) -> None:
        cells, base = self.machine.cells, self.base
        cells.clear()
        init = self.call(_DEFAULT, {})
        flow._ordering(_INIT, init, base["ring"])
        ensure(init.result == 1 and cells[base["ring"] + 8] == (4, self.config.generation), "wrong default generation")
        self.arm(0)
        accepted = []
        outputs = []
        for i in range(min(count, self.config.batch)):
            request = base["inputs"] + i * 40
            generation = 0 if mixed and not i else self.config.generation
            ident = 1 if mixed and i == 2 else i
            cells[request] = 4, generation
            cells[request + 4] = 4, ident
            cells[request + 8] = 4, 0
            cells[request + 16] = 8, flow._Address("payload", i)
            cells[request + 24] = 8, 1
            cells[request + 32] = 8, 1
            cells[base["payload"] + i] = 1, flow.Byte(i)
            ok = bool(generation) and ident not in accepted
            outputs.extend([("W", base["results"] + i * 4, 4, int(ok)),
                            ("W", base["signals"] + i * 4, 4, int(ok and not accepted))])
            if ok:
                accepted.append(i)
        run = self.call(_BATCH, {12: count})
        if count > self.config.batch:
            ensure(not run.result and not run.effects and not run.reloads, "oversize batch touched memory")
            return
        actual = [row for row in run.effects if any(base[k] <= row[1] < base[k] + 4 * self.config.batch
                                                     for k in ("results", "signals"))]
        if run.result != 1 or actual != outputs:
            raise ValueError("incorrect per-request outcomes or signals")
        if count:
            ensure(cells[base["ring"] + 4] == (4, int(not accepted)), "wrong post-batch arm state")
        self.arm(len(accepted))
        for i in accepted:
            taken = self.call(_TAKE, {12: 1})
            if (taken.result != 1 or cells[base["destination"]] != (1, flow.Byte(i))
                    or cells[base["request"]] != (4, i) or cells[base["length"]] != (8, 1)):
                raise ValueError("incorrect batch delivery")
        ensure(self.call(_TAKE, {12: 1}).result == 0, "extra batch delivery")

    def notify(self, identity: int, signal: int) -> None:
        legal = 0 < identity < self.identities and signal in (0, 1)
        run = self.call(_NOTIFY, {11: identity, 12: signal})
        write = legal and signal == 1
        if (run.result != int(legal)
                or run.effects != ([("W", self.base["send"], 8, identity)] if write else [])
                or run.fences != ([(0, 15, 15), (1, 15, 15)] if write else [])):
            raise ValueError("incorrect ordered notification")

    def poll(self, identity: int, bits: int) -> None:
        legal = 0 < identity < self.identities
        pending = self.base["pending"]
        self.machine.cells[pending] = 8, bits
        run = self.call(_POLL, {11: identity})
        if (run.result != ((bits >> identity) & 1 if legal else (1 << 64) - 1)
                or run.effects != ([("R", pending, 8, bits)] if legal else [])
                or run.fences != ([(0, 15, 15), (1, 15, 15)] if legal else [])):
            raise ValueError("incorrect ordered pending read")


def _placements() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    for placement in ("lower", "upper"):
        fixture = _Fixture(product, placement, product.body)
        for count in range(product.config.batch + 2):
            fixture.batch(count, False)
            fixture.batch(count, True)
        for identity in (*range(fixture.identities + 1), (1 << 64) - 1):
            for signal in (0, 1, 2):
                fixture.notify(identity, signal)
            bit = 1 << (identity % 64)
            fixture.poll(identity, bit)
            fixture.poll(identity, ((1 << 64) - 1) ^ bit)


def _controls() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    machine, entries, bounds = _inputs(product, "lower", product.body)
    base = min(machine.code)

    def changed(pc: int, op: str, args: list[int]) -> bytes:
        offset = pc - base
        return product.body[:offset] + dialect.encode(op, args, pc).to_bytes(4, "little") + product.body[offset + 4:]

    for run in flow.normal(machine, entries, bounds, product.config).values():
        for pc in run.path:
            if machine.code[pc].op == "fence":
                body = changed(pc, "fence", [3, 1])
                _refused(partial(flow.normal, *_inputs(product, "lower", body), product.config), "ordering fence")
    for name, op, args, replacement, reason in (
            (_BATCH, "lc", (14, 16, 5), [14, 8, 5], "unexpected request field"),
            (_BATCH, "sw", (10, 0, 5), [10, 4, 5], "incorrect per-request"),
            (_NOTIFY, "sd", (11, 0, 10), [12, 0, 10], "incorrect ordered notification")):
        pc, = (pc for pc, word in machine.code.items() if pc >= entries[name] and (word.op, word.args) == (op, args))
        fixture = _Fixture(product, "lower", changed(pc, op, replacement))
        if name == _BATCH:
            _refused(partial(fixture.batch, 3, True), reason)
        else:
            _refused(partial(fixture.notify, 2, 1), reason)


def coverage(report: dict[str, int]) -> None:
    """Independently choose the consumer positions in each possible pair of paths.

    Positions below count producer accesses completed before each consumer
    step. For each initial condition the release position alone decides
    whether an identifier and space are available at a producer's tail read.
    """
    totals: Counter[str] = Counter()
    for first, second, take in product((0, 1), repeat=3):
        producer = 4 + 2 * (first + second)
        consumer = 5 + take
        published = ([3] if first else []) + ([5 + 2 * first] if second else [])
        for positions in combinations(range(producer + consumer), consumer):
            sampled = positions[0]
            released = positions[2] - 2 if take else producer
            arm = positions[-3] - (consumer - 3)
            recheck = positions[-2] - (consumer - 2)
            before_first = released < 2
            before_second = released < 4 + 2 * first
            # Empty with two fresh, repeated, stale-first and stale-last IDs.
            # Then one reused ID twice, a live duplicate and a fresh ID,
            # one remaining space, and a full ring.
            decisions = ((1, 1), (1, before_second), (0, 1), (1, 0),
                         (before_first, before_second and not first), (0, 1),
                         (1, before_second), (before_first, before_second and not first))
            for i, decision in enumerate(decisions):
                if (first, second) != decision:
                    continue
                if take != (i >= 4 or any(n <= sampled for n in published)):
                    continue
                # The last three fixtures cannot empty in one take.
                waiting = i <= 4 and int(i == 4) + sum(n <= recheck for n in published) == take
                late = any(n > recheck for n in published)
                exchanges = [n + 1 for n in published]
                for armed in (0, 1):
                    signals = int(any(n > arm for n in exchanges)) + int(armed and any(n <= arm for n in exchanges))
                    totals["orders"] += 1
                    totals["delivered"] += take
                    totals["pending_at_sleep"] += waiting and late
                    totals["notification_stores"] += signals
                    totals["both_signalled"] += signals == 2
                    totals["_then_".join("success" if ok else "refusal" for ok in decision)] += 1
    ensure(totals == {k: v for k, v in report.items() if k != "representatives"}
           and 0 < report["representatives"] < report["orders"], f"lost batch orders or decisions: {report}")


def _concurrent() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    device = copy_notification.layout(TOOLS.parent)
    reports = []
    for placement in ("lower", "upper"):
        trial = tal_copy_schedule.Trial(*_inputs(product, placement, product.body), product.config)
        report = batch_replay.compare(trial, device)
        coverage(report)
        ensure(not trial.machine.cells, "overlap changed the caller's memory")
        reports.append(report)
    ensure(reports[0] == reports[1], "different batch decisions after translation")


def _reduction() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    trial = tal_copy_schedule.Trial(*_inputs(product, "upper", product.body), product.config)
    device = copy_notification.layout(TOOLS.parent)
    producer, consumer = batch_replay._actors(trial, device)
    first = tal_copy_schedule._ID
    requests = (first + 1, first + 2)
    initial, queue = batch_replay._prepare(producer, 2, 0, requests)
    orders = list(batch_replay._orders(product.config.capacity, (first, first + 1), requests))
    # The second identifier stays live, and the fresh request always succeeds.
    ensure(len(set(orders)) == len(orders) == comb(12, 6), "missing or duplicate batch orders")
    outcomes: Counter[tuple[object, ...]] = Counter()
    for groups, sign in ((batch_replay._groups(iter(orders)), 1), (((o, 1) for o in orders), -1)):
        for order, weight in groups:
            cells = initial.copy()
            producer.machine.cells = consumer.machine.cells = cells
            verdict = batch_replay._replay(producer, consumer, order, queue, requests, 0, device[2] - 1)
            outcomes[verdict, tuple(sorted(cells.items()))] += sign * weight
    ensure(not any(outcomes.values()), "reduction changed final memory, delivery, wake or multiplicity")


def _mutations() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    trial = tal_copy_schedule.Trial(*_inputs(product, "lower", product.body), product.config)
    device = copy_notification.layout(TOOLS.parent)
    base = min(trial.machine.code)
    for name, offset, op, args, reason in (
        (_BATCH, 112, "cincoffsetimm", [5, 5, 0], "per-item batch result"),
        (_BATCH, 128, "sw", [10, 0, 5], "per-item batch result"),
        (_SLEEP, 28, "sub", [10, 5, 5], "recheck decision"),
        (_NOTIFY, 28, "sd", [12, 0, 10], "notification store"),
        (_POLL, 24, "srl", [5, 5, 0], "pending bit"),
    ):
        text = bytearray(product.body)
        pc = trial.entries[name] + offset
        text[pc - base:pc - base + 4] = dialect.encode(op, args, pc).to_bytes(4, "little")
        changed = replace(trial.machine, code=tal_copy_decode.extent(bytes(text), base))
        _refused(partial(batch_replay.compare, replace(trial, machine=changed), device), reason)


def cases() -> list[Case]:
    return [Case("partial and mixed batches, arm and ordered device effects", _placements),
            Case("concurrent batch outcomes and pending bits after rearm", _concurrent),
            Case("grouped and direct batch interleavings agree", _reduction),
            Case("changed second outcome, wake and interrupt instructions", _mutations),
            Case("weakened fences and misdirected adapter accesses", _controls)]
