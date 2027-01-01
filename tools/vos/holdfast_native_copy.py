# SPDX-License-Identifier: Apache-2.0
"""Check the serialized Stage 0 copy core against the frozen Q25bb caller.

The caller views and the service's backing store occupy disjoint ranges of
one arena. This checks the public observations at the core boundary. The C
adapter and its transfers have a separate [footprint check](holdfast_footprint.py).
"""

import hashlib
import json
from collections import Counter, deque
from collections.abc import Callable, Generator, Iterator, Mapping
from dataclasses import astuple, dataclass, replace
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
# CanTake reads the state byte and the four-byte length. Take reads
# the length again before testing the destination descriptor's bound.
_TAKE_LENGTH_READS: Final = 1 + 4 + 4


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


def _round_trip() -> Iterator[_Call]:
    """Cross the last slot with a full, nonuniform payload and a pending generation change."""
    original = bytes((i + i // 256) % 256 for i in range(_STRIDE))
    replacement = bytes(byte ^ 0xFF for byte in original)
    yield _Call("Submit", "unknown-operation", False, op=len(_LIMITS))
    yield _Call("Submit", "last-slot", True, request=0xFFFFFFFF, op=1, length=_STRIDE, source=original)
    yield _Call("InitGeneration", "nonempty", False, generation=2)
    yield _Call("Take", "busy", False, readers=255, source=replacement)
    yield _Call("Take", "short", False, extent=_STRIDE - 1)
    yield _Call("Take", "last-slot", True, request=0xFFFFFFFF, extent=_STRIDE, payload=original)
    yield _Call("InitGeneration", "empty", True, generation=2)
    yield _Call("Submit", "stale", False, request=0xFFFFFFFF)
    yield _Call("Submit", "first-slot", True, generation=2, request=0xFFFFFFFF, op=2)
    yield _Call("Take", "first-slot", True, request=0xFFFFFFFF, extent=0)


def _interleaved() -> Iterator[_Call]:
    """Predict FIFO results from immutable caller snapshots without indexing the ring."""
    live: deque[tuple[int, bytes]] = deque()

    def submit(request: int, serial: int, generation: int = 1) -> _Call:
        op = serial % len(_LIMITS)
        length = min(_LIMITS[op], 3 + serial % 73)
        payload = bytes((serial * 7 + i * 13) % 256 for i in range(length))
        live.append((request, payload))
        return _Call("Submit", "refill" if serial >= _CAPACITY else "fill", True, generation,
                     request, op, length, length, payload)

    def take() -> _Call:
        request, payload = live.popleft()
        return _Call("Take", "snapshot", True, request=request, payload=payload,
                     extent=len(payload), source=bytes(b ^ 255 for b in payload))

    for i in range(_CAPACITY):
        yield submit(0xFFFF0000 + i, i)
    serial = _CAPACITY
    for count in (1, 8, 17, 38):
        yield _Call("Submit", "full", False, request=serial)
        yield _Call("InitGeneration", "nonempty", False, generation=2)
        recycled = []
        for _ in range(count):
            request, payload = live[0]
            if payload:
                yield _Call("Take", "short", False, extent=len(payload) - 1)
            yield _Call("Take", "busy", False, readers=1)
            yield take()
            recycled.append(request)
        # Even when space is available, the first and last surviving IDs remain reserved.
        for request in (live[0][0], live[-1][0]):
            yield _Call("Submit", "duplicate", False, request=request)
        for request in reversed(recycled):
            yield _Call("Submit", "stale", False, generation=2, request=request)
            yield submit(request, serial)
            serial += 1
    while live:
        yield take()
    yield _Call("InitGeneration", "renew", True, generation=2)
    yield _Call("Submit", "stale", False, request=0xFFFF0000)
    yield submit(0xFFFF0000, serial, 2)
    yield take()
    yield _Call("Take", "empty", False)


def _scan_cases() -> Iterator[tuple[int, int, int, bool]]:
    """Start at counter 255. Give each physical slot a distinct high byte in its ID."""
    for distance in range(256):
        # Test the first excluded slot. At capacity or beyond, use a missing ID.
        yield distance, (255 + distance) % _CAPACITY if distance < _CAPACITY else _CAPACITY, 3, distance > _CAPACITY
    for slot in range(_CAPACITY):
        yield _CAPACITY, slot, 3, True
    for state in range(256):
        # Check the decoder in the second of three records across wrap.
        yield 3, 0, state, 1 <= state <= 5


def _scan_reads(
    arena: bytearray, base: int, consumed: int, distance: int, request: int,
) -> Generator[ByteEvent, None, bool]:
    if distance > _CAPACITY:
        return True
    duplicate = False
    for index in range(consumed, consumed + distance):
        address = base + 16 * (index % _CAPACITY)
        state = arena[address + 12]
        yield "R", address + 12, state
        if 1 <= state <= 5:
            for offset in range(address, address + 4):
                yield "R", offset, arena[offset]
            if int.from_bytes(arena[address:address + 4], "little") == request:
                duplicate = True
    return duplicate


def _scan_checks(functions: Mapping[str, Node] | None) -> dict[str, object]:
    """Compare membership and all ordered reads, even after a successful match."""
    meta = execution.Span(1, _META.length, False)
    ids = [(slot << 24) | 0xC5B4A3 for slot in range(_CAPACITY)]
    initial = bytearray(b"\xa5" * (meta.length + 2))
    for slot, request in enumerate(ids):
        base = meta.base + 16 * slot
        initial[base:base + 4] = request.to_bytes(4, "little")
        initial[base + 12] = 3
    counts: Counter[str] = Counter()
    trace = hashlib.sha256()
    for distance, slot, state, expected in _scan_cases():
        arena = initial.copy()
        arena[meta.base + 12] = state
        ring = {"Generation": 1, "Produced": (255 + distance) % 256, "Consumed": 255}
        request = ids[slot] if slot < _CAPACITY else 0xFFFFFFFF
        events = list(_scan_reads(arena, meta.base, ring["Consumed"], distance, request))
        if functions is not None:
            machine = execution.Machine(functions, arena.copy())
            actual_ring = ring.copy()
            actual = machine.call("HasLiveRequestId", actual_ring, meta, request)
            if actual is not expected or machine.field_writes or actual_ring != ring:
                raise ValueError(f"Stage 0 live ID mismatch at distance {distance}, slot {slot}, state {state}")
            _check_memory("live ID scan", machine, arena, events)
        counts["overfull" if distance > _CAPACITY else "found" if expected else "absent"] += 1
        counts["reads"] += len(events)
        row = (ring, request, state, expected, events)
        trace.update((json.dumps(row, separators=(",", ":")) + "\n").encode())
    return {**counts, "trace_sha256": trace.hexdigest()}


def _metadata_reads(call: _Call, ring: Mapping[str, int], arena: bytearray) -> Iterator[ByteEvent]:
    """Follow the guard and body reads in the serialized core, before any stores."""
    produced, consumed = ring["Produced"], ring["Consumed"]
    occupancy = (produced - consumed) % 256
    if call.name == "Submit":
        if (not ring["Generation"] or call.generation != ring["Generation"] or call.op >= len(_LIMITS)
                or call.length > min(call.extent, _LIMITS[call.op]) or occupancy >= _CAPACITY):
            return
        # The scan visits the entire live window even if the first ID matches.
        duplicate = yield from _scan_reads(arena, _META.base, consumed, occupancy, call.request)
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


def _descriptors(call: _Call, events: list[ByteEvent]) -> list[tuple[execution.Span, str]]:
    """Predict the serialized caller's guard prefix, including short-circuit exits."""
    if call.name == "InitGeneration":
        return []
    fields = ("CanRead", "CanWrite", "Length")
    reads = [(_META, field) for field in fields]
    if call.name == "Submit":
        reads.extend((_STAGING, field) for field in fields)
        reads.append((_SRC, "CanRead"))
        if call.length <= min(_STRIDE, call.extent):
            reads.append((_SRC, "Length"))
    else:
        staging = replace(_STAGING, writable=False)
        reads.extend(((staging, "CanRead"), (staging, "Length"), (_DST, "CanRead"), (_DST, "CanWrite")))
        if len(events) >= _TAKE_LENGTH_READS:
            reads.append((_DST, "Length"))
    return reads


def _check_order(
    label: str, machine: execution.Machine, reads: list[tuple[execution.Span, str]],
    writes: list[str], destination: execution.Span | None,
) -> None:
    """Interleave guards and publication with the already checked arena accesses."""
    expected: list[tuple[int, execution.Span | None, str]] = [
        (_TAKE_LENGTH_READS if span == destination and field == "Length" else 0, span, field)
        for span, field in reads
    ]
    # Each successful call stores each scalar once, after every byte transfer.
    expected.extend((len(machine.events), None, field) for field in writes)
    if machine.field_events != expected:
        raise ValueError(f"{label} descriptor reads or scalar stores out of order")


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
        # Keep the source loan fixed through nested calls. Only publish the
        # private ring and memory once the guarded invocation has returned.
        ring = self.ring.copy()
        machine = execution.Machine(self.functions, self.arena.copy())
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
        with machine.reserve(_SRC):
            result = machine.call(call.name, ring, *args, *outputs)
        label = f"Stage 0 {call.name} {call.case}"
        if result is not call.accepted or any(type(ref.value) is not int or ref.value != value
                                              for ref, value in zip(outputs, expected, strict=True)):
            raise ValueError(f"{label} verdict or scalar output differs")
        if ring != expected_ring:
            raise ValueError(f"{label} ring differs")
        _check_memory(label, machine, expected_arena, events)
        _check_order(label, machine, _descriptors(call, events), fields, _DST if call.name == "Take" else None)
        self.ring, self.arena = ring, machine.arena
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


def _denials(
    submit: bool,
) -> Iterator[tuple[str, execution.Span, execution.Span, execution.Span, list[tuple[execution.Span, str]]]]:
    """Generate single guard failures and the descriptor reads up to each failure."""
    stage = replace(_STAGING, writable=submit)
    caller = execution.Span(_CALLER, 3, not submit)
    meta_reads = [(_META, field) for field in ("CanRead", "CanWrite", "Length")]
    stage_fields = ("CanRead", "CanWrite", "Length") if submit else ("CanRead", "Length")
    caller_fields = ("CanRead",) if submit else ("CanRead", "CanWrite")
    for i, field in enumerate(stage_fields):
        changed = replace(stage, readable=field != "CanRead", writable=submit and field != "CanWrite",
                          length=stage.length - int(field == "Length"))
        yield ("stage-" + field, _META, changed, caller,
               [*meta_reads, *((changed, f) for f in stage_fields[:i + 1])])
    prefix = [*meta_reads, *((stage, f) for f in stage_fields)]
    for i, field in enumerate(caller_fields):
        changed = replace(caller, readable=field != "CanRead", writable=not submit and field != "CanWrite")
        yield ("caller-" + field, _META, stage, changed,
               [*prefix, *((changed, f) for f in caller_fields[:i + 1])])
    # Overlap one byte in each orientation. Put the third span outside both.
    for left, right in ((0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)):
        spans: list[execution.Span] = [_META, stage, caller]
        spans[left] = replace(spans[left], base=0)
        spans[right] = replace(spans[right], base=spans[left].length - 1)
        last = 3 - left - right
        spans[last] = replace(spans[last], base=spans[right].base + spans[right].length)
        m, s, c = spans
        fields = [(m, f) for _, f in meta_reads] + [(s, f) for f in stage_fields]
        if last != 2:
            fields.extend((c, f) for f in caller_fields)
        yield f"overlap-{left}-{right}", m, s, c, fields
    short = replace(caller, length=2)
    yield "short", _META, stage, short, [*prefix, *((short, f) for f in (*caller_fields, "Length"))]


def _authority(functions: Mapping[str, Node] | None) -> dict[str, object]:
    """Check the caller and staging guards against a ready three-byte record."""
    trace = hashlib.sha256()
    counts: Counter[str] = Counter()
    for name in ("Submit", "Take"):
        submit = name == "Submit"
        for case, meta, stage, caller, fields in _denials(submit):
            arena = bytearray(_CALLER + 3)
            base = meta.base
            arena[base:base + 16] = bytes.fromhex("07000000 01000000 03000000 03000000")
            initial = {"Generation": 1, "Produced": 1, "Consumed": 0}
            # The destination bound follows CanTake's state and length checks and Take's second length read.
            reads = (12, 8, 9, 10, 11, 8, 9, 10, 11) if not submit and case == "short" else ()
            events: list[ByteEvent] = [("R", base + i, arena[base + i]) for i in reads]
            if functions is not None:
                machine = execution.Machine(functions, arena.copy())
                ring = initial.copy()
                first, second = execution.Ref(92), execution.Ref(91)
                args = (1, 8, 1, caller, 3, 3, first) if submit else (caller, 3, first, second)
                result = machine.call(name, ring, meta, stage, *args)
                label = f"Stage 0 {name} {case}"
                if result is not False or ring != initial or (first.value, second.value) != (92, 91):
                    raise ValueError(f"{label} guard verdict or outputs differ")
                _check_memory(label, machine, arena, events)
                _check_order(label, machine, fields, [], None if submit else caller)
            row = (name, case, *map(astuple, (meta, stage, caller)), [(astuple(s), f) for s, f in fields], events)
            trace.update((json.dumps(row, separators=(",", ":")) + "\n").encode())
            counts[name] += 1
    return {"refusals": dict(counts), "trace_sha256": trace.hexdigest()}


def service_checks(functions: Mapping[str, Node] | None, *, interleaved: bool = False) -> dict[str, object]:
    """Exercise the service projection's scan and queue cases, or rebuild their offline expectations."""
    trial = _Trial(functions if functions is not None else {}, cursor=255)
    replay = trial.run if functions is not None else trial.predict
    result: dict[str, object] = {"live_id": _scan_checks(functions), "round_trip": _campaign(replay, _round_trip())}
    if interleaved:
        trial = _Trial(functions if functions is not None else {}, cursor=253)
        result["interleaved"] = _campaign(trial.run if functions is not None else trial.predict, _interleaved())
        result["authority"] = _authority(functions)
    return result
