# SPDX-License-Identifier: Apache-2.0
"""[Predict timed copy instructions and memory](../../docs/implementation/contracts/roster-measurement.md#instruction-and-memory-agreement-on-timed-visits).

The independent machine sees the caller's schedule, layout and checked
words. It never receives branch outcomes or loads from the measured run.
"""

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, override

from vos import (
    compiler_diff,
    copy_activation,
    copy_authority,
    copy_sweep,
    copy_target,
    copy_visit_caller,
    holdfast_packet_caller,
)
from vos import tal_copy_flow as flow
from vos.composition_copy_activation import _Grant
from vos.tal_copy_schedule import _Endpoint

if TYPE_CHECKING:
    from collections.abc import Iterator

    from vos import (
        copy_measurement,
        copy_service,
        copy_slots,
        copy_work,
        ring_trace,
        tal_copy_decode,
    )

_NOTIFY = "vos_copy_notify"
type _Event = tuple[int, str, tuple[int, ...]]


@dataclass
class _Execution(_Endpoint):
    start: int = 0
    resume: int = 0
    payloads: list[int] = field(default_factory=list)
    effects: deque[_Event] = field(default_factory=deque)

    @override
    def _parameters(self, name: str) -> dict[int, str]:
        return {10: "send"} if name == _NOTIFY else super()._parameters(name)

    @override
    def _external(self, name: str, role: str, offset: int, op: str, width: int) -> bool:
        if name == _NOTIFY:
            if (role, offset, op) != ("send", 0, "sd"):
                raise ValueError("unexpected measured notification access")
            return False
        return super()._external(name, role, offset, op, width)

    def _packed(self, value: flow._Word, width: int = 8) -> tuple[int, int]:
        if isinstance(value, flow._Address):
            grant = self.grants[value.role]
            # The timed stack capability covers the 16-byte caller frame
            # above the logical service budget.
            size = compiler_diff.STACK_BYTES if value.role == "service_stack" else grant.size
            bits = holdfast_packet_caller._data_capability(grant.base, size, grant.permissions) + value.offset
        elif isinstance(value, flow._Link):
            cursor = self.resume if value.resume == -1 else value.resume
            bits = holdfast_packet_caller._DEVELOPMENT_PCC | holdfast_packet_caller._BACKWARD | cursor
        elif isinstance(value, flow.Byte):
            bits = self.payloads[value.position]
        else:
            bits = value & ((1 << (8 * width)) - 1)
        return int(isinstance(value, (flow._Address, flow._Link))), bits

    def _record(self, order: int, kind: str, address: int, width: int, value: flow._Word) -> None:
        self.effects.append((order, kind, (address, width, *self._packed(value, width))))

    @override
    def _write_register(self, step: int, register: int, value: flow._Word) -> None:
        self.effects.append((self.start + step, "X", (register, *self._packed(value))))

    def enter(self, name: str, pc: int, args: dict[int, int], registers: dict[int, tuple[int, int]]) -> None:
        expected = {1: self._packed(flow._Link(-1)),
                    2: self._packed(flow._Address("service_stack", self.grants["service_stack"].size)),
                    5: (1, holdfast_packet_caller._DEVELOPMENT_PCC | pc)}
        expected.update({reg: (0, scalar) for reg, scalar in args.items()})
        expected.update({reg: self._packed(flow._Address(role, 0)) for reg, role in self._parameters(name).items()})
        for reg, value in expected.items():
            if registers.get(reg) != value:
                raise ValueError(f"timed caller register {reg} differs at {name}")

    @override
    def _memory(self, name: str, word: tal_copy_decode.Word, registers: list[flow._Word],
                stack: flow._Cells, run: flow.Run) -> flow._Word:
        before = len(run.effects)
        loaded = super()._memory(name, word, registers, stack, run)
        order = self.start + len(run.path) - 1
        if before != len(run.effects):
            for effect in run.effects[before:]:
                self._record(order, *effect)
        else:
            # The stack is private to this call. Its accesses are absent
            # from the externally visible effect list.
            reg, offset, base = word.args
            pointer = registers[base]
            if not isinstance(pointer, flow._Address) or pointer.role != "service_stack":
                raise ValueError("unaccounted copy memory operation")
            address = self.grants[pointer.role].base + pointer.offset + offset
            store = word.op.startswith("s")
            self._record(order, "W" if store else "R", address, copy_authority._WIDTH[word.op],
                         registers[reg] if store else loaded)
        return loaded


def _calls(visits: list[copy_measurement.Visit], config: copy_service.Config,
           identity: int) -> Iterator[tuple[str, dict[int, int], int]]:
    """Inputs and expected returns of the [timed caller](copy_measurement.py#_caller)."""
    yield "vos_copy_init_generation", {11: config.generation}, 1
    for visit in visits:
        if visit.offered and not visit.offset:
            yield "vos_copy_prepare_sleep", {}, 1
            for index in range(visit.offered + int(visit.offered == config.capacity)):
                accepted = index < visit.offered
                yield "vos_copy_submit", {11: config.generation, 12: index + 1, 13: index % 2, 15: 1, 16: 1}, int(accepted)
                if accepted:
                    yield _NOTIFY, {11: identity, 12: int(index == 0)}, 1
        for _ in range(max(1, visit.count)):
            yield "vos_copy_take", {12: 1}, int(visit.count > 0)


class Observer:
    """Compare at most one predicted invocation at a time in the existing capture pass."""

    def __init__(self, work: copy_work.Observer, slots: copy_slots.Observer, config: copy_service.Config,
                 layout: ring_trace.CopyRingLayout, sites: dict[str, int], visits: list[copy_measurement.Visit],
                 divisor: int) -> None:
        self.work = work
        self.slots = slots
        self.calls = _calls(visits, config, layout.notification_identity)
        self.counts: Counter[str] = Counter()
        self.path: deque[int] = deque()
        self.caller = copy_visit_caller.Caller(work.lo - copy_activation.SERVICE_OFFSET, sites, layout,
                                               len(visits), divisor)
        self.sources = sites["balance"] + 8
        # The caller has reserved its own 16-byte frame above the service.
        grants = {name: _Grant(base, width, permissions, base) for name, base, width, permissions in (
            ("service_stack", sites["__vos_stack"], compiler_diff.STACK_BYTES - 16, 9),
            ("ring", layout.ring_base, copy_target.RING_BYTES, 2),
            ("destination", sites["delivered"], 1, 2), ("length", layout.length_output, 8, 2),
            ("request", layout.request_output, 4, 2), ("signal", sites["signal"], 4, 2),
            ("send", layout.send_address, 8, 2), ("payload", copy_sweep.GRANT, 1, 1))}
        self.machine = _Execution(work.words, grants, config.maximum, config.capacity)

    def _predict(self, order: int, pc: int, resume: int) -> None:
        expected = next(self.calls, None)
        if expected is None or self.work.public.get(pc) != expected[0]:
            raise ValueError(f"unexpected measured copy call at {order}")
        name, args, result = expected
        machine = self.machine
        if name == "vos_copy_submit":
            request = args[12]
            source = copy_sweep.GRANT if request == 1 else self.sources + (request - 2) * 8
            machine.grants["payload"] = _Grant(source, 1, 1, source)
            machine.cells[source] = 1, flow.Byte(len(machine.payloads))
            machine.payloads.append(request)
        machine.start, machine.resume = order, resume
        machine.enter(name, pc, args, self.caller.registers)
        limit = self.work.bounds[pc]
        run = machine.call(name, pc, args, limit.instructions, limit.stack_bytes)
        if run.result != result:
            raise ValueError(f"unexpected decoded return from {name}")
        self.path.extend(run.path)
        self.counts["calls"] += 1

    def instruction(self, order: int, pc: int, raw: int) -> None:
        if self.machine.effects and self.machine.effects[0][0] < order:
            effect = "register" if self.machine.effects[0][1] == "X" else "memory"
            raise ValueError(f"missing decoded {effect} effect before {order}")
        service = self.work.lo <= pc < self.work.hi
        if not self.path:
            self.caller.step(order, pc, raw, service)
        if service and not self.path:
            previous = self.work.previous
            if previous is None:
                raise ValueError("missing timed copy caller")
            self._predict(order, pc, previous[0] + 4)
        if self.path:
            if self.path.popleft() != pc:
                raise ValueError(f"decoded copy path differs at {order}")
            self.counts["instructions"] += 1
        self.work.record(order, pc, raw)

    def traffic(self, order: int, pc: int, kind: str, fields: tuple[int, ...]) -> None:
        service = self.work.lo <= pc < self.work.hi
        if service:
            if not self.machine.effects or self.machine.effects.popleft() != (order, kind, fields):
                effect = "memory" if kind in ("R", "W") else "register"
                raise ValueError(f"decoded copy {effect} differs at {order}, {pc:#x}")
            if kind == "X":
                self.counts["capability_writes" if fields[1] else "scalar_writes"] += 1
            else:
                self.counts["capability_accesses" if fields[2] else "scalar_accesses"] += 1
        self.caller.record(order, kind, fields, service)
        self.slots.record(order, pc, kind, fields)

    def finish(self) -> dict[str, int]:
        if (self.path or self.machine.effects or not self.caller.done or next(self.calls, None) is not None
                or self.counts["instructions"] != self.work.attributed or self.counts["calls"] != len(self.work.calls)):
            raise ValueError("incomplete timed copy execution comparison")
        return {**self.counts, **self.caller.counts}
