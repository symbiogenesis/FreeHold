# SPDX-License-Identifier: Apache-2.0
"""Check the serialized Stage 0 copy core against the frozen Q25bb caller.

The caller views and the service's backing store occupy disjoint ranges of
one arena. This checks the public observations at the core boundary. The C
adapter and its transfers have a separate [footprint check](holdfast_footprint.py).
"""

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal

from vos import copy_q25bb_client
from vos import holdfast_native_execution as execution

if TYPE_CHECKING:
    from vos.holdfast_native_execution import ByteEvent, Node

CALLER_SHA256: Final = {
    copy_q25bb_client.HOLDFAST_CLIENT_C: "c7aa335602bc1512892c571459226a6d9d164eda8e4f6e057414a67dfb683e44",
    copy_q25bb_client.HOLDFAST_CLIENT_H: "7820ab3f57345e0d3c5bb0abc360e470493e572dfde9e2309c78b6b050c2c41d",
}
_CAPACITY: Final = 64
_LIMITS: Final = (4096, 4096, 0, 64, 0)
_STRIDE: Final = max(_LIMITS)
_META: Final = execution.Span(0, 16 * _CAPACITY, True)
_STAGING: Final = execution.Span(_META.length, _STRIDE * _CAPACITY, True)
_CALLER: Final = _STAGING.base + _STAGING.length
_VIEW: Final = _STRIDE + 1
_SRC: Final = execution.Span(_CALLER + 1, _VIEW, False)
_DST: Final = execution.Span(_SRC.base + _VIEW + 1, _VIEW, True)


@dataclass(frozen=True)
class _Call:
    name: Literal["InitGeneration", "Submit", "Take"]
    case: str
    accepted: bool
    generation: int = 1
    request: int = 0
    op: int = 0
    extent: int = _VIEW
    length: int = 0
    source: bytes = b""
    payload: bytes = b""
    readers: int = 0


def _calls() -> Iterator[_Call]:
    """Public inputs and expected outputs, independent of the exported constants and functions."""
    original = bytes.fromhex("123456")
    yield _Call("InitGeneration", "initialize", True)
    yield _Call("Take", "empty", False)
    yield _Call("Submit", "stale", False, 2, 41, extent=3, length=3, source=original)
    yield _Call("Submit", "short-source", False, request=41, extent=2, length=3)
    yield _Call("Submit", "submit", True, request=41, extent=3, length=3)
    yield _Call("Submit", "duplicate", False, request=41, extent=1, length=1)
    yield _Call("Take", "too-small", False, extent=2)
    yield _Call("Take", "snapshot", True, request=41, source=b"\xf2" * 3, payload=original)
    yield _Call("Take", "drain", False)
    yield _Call("InitGeneration", "zero-generation", False, generation=0)
    yield _Call("Submit", "reuse", True, request=41, extent=1, length=1)
    yield _Call("Take", "reuse", True, request=41, extent=1, payload=b"\xf2")
    yield _Call("InitGeneration", "renew", True, generation=2)
    yield _Call("Submit", "old-generation", False, request=41, extent=1, length=1)
    yield _Call("Submit", "new-generation", True, 2, 41, extent=1, length=1)
    yield _Call("Take", "new-generation", True, request=41, extent=1, payload=b"\xf2")

    yield _Call("InitGeneration", "capacity", True)
    for window in range(2 * 256 // _CAPACITY + 1):
        data = bytes((window * 11 + i * 3) % 256 for i in range(_CAPACITY))
        for i, byte in enumerate(data):
            yield _Call("Submit", "fill", True, request=100 + i, extent=1, length=1, source=bytes([byte]))
        yield _Call("Submit", "full", False, request=100 + _CAPACITY, extent=1, length=1)
        for i, byte in enumerate(data):
            yield _Call("Take", "fifo", True, request=100 + i, source=b"\xff", payload=bytes([byte]))
    yield _Call("Take", "drain", False)

    yield _Call("InitGeneration", "payload", True)
    for op, limit in enumerate(_LIMITS):
        pattern = bytes([21 + op]) * _VIEW
        yield _Call("Submit", "over-limit", False, request=op, op=op, extent=limit + 1,
                    length=limit + 1, source=pattern)
        yield _Call("Take", "over-limit", False)
        yield _Call("Submit", "limit", True, request=op, op=op, extent=limit, length=limit)
        yield _Call("Take", "limit", True, request=op, extent=limit, payload=pattern[:limit])


def _controls() -> Iterator[_Call]:
    """Supplement the frozen caller with a wire-index wrap and a live reader."""
    for request in (0x12345678, 0xFFFFFFFF):
        yield _Call("Submit", "wrap", True, request=request, extent=1, length=1, source=b"\x5a")
    yield _Call("Submit", "duplicate-across-wrap", False, request=0x12345678, extent=1, length=1)
    yield _Call("Take", "live-reader", False, readers=1)
    for request in (0x12345678, 0xFFFFFFFF):
        yield _Call("Take", "wrap", True, request=request, payload=b"\x5a")


def _metadata_reads(call: _Call, ring: Mapping[str, int], arena: bytearray) -> Iterator[ByteEvent]:
    """Follow the guard and body reads in the serialized core, before any stores."""
    produced, consumed = ring["Produced"], ring["Consumed"]
    occupancy = (produced - consumed) % 256
    if call.name == "Submit":
        if (not ring["Generation"] or call.generation != ring["Generation"] or call.op >= len(_LIMITS)
                or call.length > min(call.extent, _LIMITS[call.op]) or occupancy >= _CAPACITY):
            return
        # The scan visits the entire live window even if the first ID matches.
        duplicate = False
        for index in range(consumed, consumed + occupancy):
            base = 16 * (index % _CAPACITY)
            state = arena[base + 12]
            yield "R", base + 12, state
            if 1 <= state <= 5:
                for offset in range(base, base + 4):
                    yield "R", offset, arena[offset]
                if int.from_bytes(arena[base:base + 4], "little") == call.request:
                    duplicate = True
        if not duplicate:
            offset = 16 * (produced % _CAPACITY) + 12
            yield "R", offset, arena[offset]
            # CanSubmit checked Free. Submit reads the byte again before Writing.
            if not 1 <= arena[offset] <= 5:
                yield "R", offset, arena[offset]
    elif call.name == "Take" and 0 < occupancy <= _CAPACITY:
        base = 16 * (consumed % _CAPACITY)
        yield "R", base + 12, arena[base + 12]
        if arena[base + 12] != 3:
            return
        for offset in range(base + 8, base + 12):
            yield "R", offset, arena[offset]
        if int.from_bytes(arena[base + 8:base + 12], "little") > min(call.extent, _STRIDE):
            return
        # Take repeats the length read, then checks the ID, readers and state.
        for field in (8, 9, 10, 11, 0, 1, 2, 3, 13, 12):
            yield "R", base + field, arena[base + field]


def _effects(call: _Call, ring: dict[str, int], arena: bytearray) -> tuple[list[str], list[ByteEvent]]:
    """Apply the expected transition and return all ordered arena reads and writes."""
    events = list(_metadata_reads(call, ring, arena))
    if not call.accepted:
        return [], events
    if call.name == "InitGeneration":
        ring["Generation"] = call.generation
        return ["ring.Generation"], []
    submit = call.name == "Submit"
    cursor = "Produced" if submit else "Consumed"
    slot = ring[cursor] % _CAPACITY
    ring[cursor] = (ring[cursor] + 1) % 256
    meta, staged = 16 * slot, _STAGING.base + _STRIDE * slot

    def write(base: int, data: bytes) -> None:
        arena[base:base + len(data)] = data
        events.extend(("W", base + i, byte) for i, byte in enumerate(data))

    if submit:
        write(meta + 12, b"\x01\x00")
        payload = bytes(arena[_SRC.base:_SRC.base + call.length])
        src, dst = _SRC.base, staged
    else:
        payload = call.payload
        src, dst = staged, _DST.base
    arena[dst:dst + len(payload)] = payload
    for i, byte in enumerate(payload):
        events.extend((("R", src + i, byte), ("W", dst + i, byte)))
    if submit:
        for i, word in enumerate((call.request, call.op, call.length)):
            write(meta + 4 * i, word.to_bytes(4, "little"))
        write(meta + 12, b"\x03\x00")
        return ["ring.Produced", "signal"], events
    write(meta, bytes(14))
    return ["ring.Consumed", "outLength", "outRequestId"], events


def _check_memory(label: str, machine: execution.Machine, arena: bytearray, events: list[ByteEvent]) -> None:
    if machine.arena != arena:
        raise ValueError(f"{label} staged data, metadata or caller bytes differ")
    if machine.events != events:
        raise ValueError(f"{label} ordered arena accesses differ")


class _Trial:
    def __init__(self, functions: Mapping[str, Node], cursor: int = 0) -> None:
        self.functions = functions
        self.ring = {"Generation": 1 if cursor else 0, "Produced": cursor, "Consumed": cursor}
        self.arena = bytearray(_CALLER) + b"\xe7" * copy_q25bb_client.arena_bytes_for(_STRIDE)

    def _prepare(self, call: _Call) -> None:
        self.arena[_SRC.base:_SRC.base + len(call.source)] = call.source
        if call.name == "Take":
            self.arena[_DST.base:_DST.base + _VIEW] = b"\xa5" * _VIEW
            self.arena[16 * (self.ring["Consumed"] % _CAPACITY) + 13] = call.readers

    def predict(self, call: _Call) -> list[ByteEvent]:
        self._prepare(call)
        return _effects(call, self.ring, self.arena)[1]

    def run(self, call: _Call) -> list[ByteEvent]:
        self._prepare(call)
        expected_ring = self.ring.copy()
        expected_arena = self.arena.copy()
        fields, events = _effects(call, expected_ring, expected_arena)
        machine = execution.Machine(self.functions, self.arena)
        args: tuple[object, ...]
        outputs: tuple[execution.Ref, ...]
        expected: tuple[int, ...]
        if call.name == "InitGeneration":
            args, outputs, expected = (call.generation,), (), ()
        elif call.name == "Submit":
            outputs = (execution.Ref(92),)
            args = (_META, _STAGING, call.generation, call.request, call.op, _SRC, call.extent, call.length)
            expected = (0,) if call.accepted else (92,)
        else:
            outputs = (execution.Ref(93), execution.Ref(91))
            args = (_META, _STAGING, _DST, call.extent)
            expected = (len(call.payload), call.request) if call.accepted else (93, 91)
        result = machine.call(call.name, self.ring, *args, *outputs)
        label = f"Stage 0 {call.name} {call.case}"
        if result is not call.accepted or any(type(ref.value) is not int or ref.value != value
                                              for ref, value in zip(outputs, expected, strict=True)):
            raise ValueError(f"{label} verdict or scalar output differs")
        if self.ring != expected_ring or machine.field_writes != fields:
            raise ValueError(f"{label} ring or output stores differ")
        _check_memory(label, machine, expected_arena, events)
        return machine.events


def _campaign(replay: Callable[[_Call], list[ByteEvent]], calls: Iterator[_Call]) -> dict[str, object]:
    counts: Counter[str] = Counter()
    digest = hashlib.sha256()
    trace = hashlib.sha256()
    accesses = metadata_reads = 0
    for call in calls:
        events = replay(call)
        accesses += len(events)
        metadata_reads += sum(op == "R" and offset < _META.length for op, offset, _ in events)
        trace.update((json.dumps(events, separators=(",", ":")) + "\n").encode())
        counts[f"{call.name}.{'accepted' if call.accepted else 'refused'}"] += 1
        row = (call.name, call.case, call.accepted, call.generation, call.request, call.op, call.extent,
               call.length, call.source.hex(), call.payload.hex(), call.readers)
        digest.update((json.dumps(row, separators=(",", ":")) + "\n").encode())
    return {"counts": dict(counts), "cases_sha256": digest.hexdigest(), "arena_accesses": accesses,
            "metadata_reads": metadata_reads, "arena_accesses_sha256": trace.hexdigest()}


def expected_trial() -> dict[str, object]:
    """Reconstruct the case inventory and expected access traces without running any raw IR."""
    return {"caller_sha256": CALLER_SHA256, "frozen": _campaign(_Trial({}).predict, _calls()),
            "controls": _campaign(_Trial({}, cursor=255).predict, _controls())}


def copy_trial(functions: Mapping[str, Node]) -> dict[str, object]:
    """Check core behavior with fixed inputs, then exercise refusal across wrap."""
    return {"caller_sha256": CALLER_SHA256, "frozen": _campaign(_Trial(functions).run, _calls()),
            "controls": _campaign(_Trial(functions, cursor=255).run, _controls())}
