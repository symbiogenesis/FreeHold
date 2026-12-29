# SPDX-License-Identifier: Apache-2.0
"""Serial [copy adapter controls](../admission/README.md#payload-flow-on-installed-calls) using synthetic grants."""

from dataclasses import replace
from functools import partial
from itertools import pairwise
from typing import override

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_tal_copy_flow import _inputs
from vos import copy_activation, copy_envelope, copy_notification, copy_replay, dialect
from vos import tal_copy_flow as flow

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
    """Only this test fixture can load a tagged pointer outside the stack."""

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


class _Fixture:
    def __init__(self, product: copy_replay._Product, placement: str, text: bytes) -> None:
        template, self.entries, self.bounds = _inputs(product, placement, text)
        ensure(set(self.entries) == set(copy_envelope.PUBLIC_ENTRIES) == set(_EXTRA) | set(copy_activation.CALLS),
               "unexpected public copy entry set")
        self.config = config = product.config
        send, pending, self.identities = copy_notification.layout(TOOLS.parent)
        grants = template.grants.copy()
        for role, base, size, permission in (
            ("inputs", 1 << 20, config.batch * 40, 9), ("results", 2 << 20, config.batch * 4, 2),
            ("signals", 3 << 20, config.batch * 4, 2), ("payload", 4 << 20, config.batch, 1),
            ("send", send, 8, 2), ("pending", pending, 8, 1),
        ):
            grants[role] = replace(grants["payload"], cursor=base, base=base, size=size, permissions=permission)
        regions = sorted((g.base, g.base + g.size) for g in grants.values())
        ensure(all(a[1] <= b[0] for a, b in pairwise(regions)), "aliased adapter grants")
        self.machine = _Adapters(template.code, grants, config.maximum, config.capacity)
        self.base = {k: g.base for k, g in grants.items()}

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


def cases() -> list[Case]:
    return [Case("partial and mixed batches, arm and ordered device effects", _placements),
            Case("weakened fences and misdirected adapter accesses", _controls)]
