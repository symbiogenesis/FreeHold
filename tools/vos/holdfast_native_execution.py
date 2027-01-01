# SPDX-License-Identifier: Apache-2.0
"""Bounded development execution of selected erased HoldFast Stage 0 terms.

The interpreter consumes frame-checked IR. Its spans address one initialized
byte arena per call. A shared borrow cannot write through a derived span.
There is no source evaluator, target instruction model or admission judgment.
"""

import json
import operator
from collections import Counter
from collections.abc import Callable, Generator, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Final

type Node = dict[str, Any]
type Frame = dict[str, object]
type ByteEvent = tuple[str, int, int]
_BINARY: Final[dict[str, Callable[[int, int], int]]] = {
    "+": operator.add, "*": operator.mul, "^": operator.xor, "&": operator.and_, "|": operator.or_,
    "==": operator.eq, "!=": operator.ne, "<": operator.lt, ">": operator.gt, "<=": operator.le,
    ">=": operator.ge,
}
_STATES: Final = ("Free", "Writing", "Submitted", "Accepted", "Terminal", "Reclaimed")
_WIDTHS: Final = {"u8": 8, "u32": 32, "usize": 64}
_OUTPUT_TYPES: Final = {"signal": "u32", "outLength": "usize", "outRequestId": "u32"}
_ERRORS: Final = {"FramingShort": 1, "BadMagicOrFlags": 2, "LengthOutOfBounds": 3, "ChecksumRejected": 4}
PACKET_CASES: Final = ("empty", "full", "partial", "short", "bad-magic", "oversized",
                       "checksum", "overlap", "bad-flags-and-oversized")


def _uint(value: object, width: int = 64) -> int:
    if type(value) is not int or not 0 <= value < (1 << width):
        raise ValueError(f"Stage 0 expected an unsigned {width}-bit integer")
    return value


def _boolean(value: object) -> bool:
    if type(value) is not bool:
        raise ValueError("Stage 0 expected a boolean")
    return value


@dataclass
class Ref:
    """An unsigned output cell shared with the caller."""

    value: int


@dataclass(frozen=True)
class _Conversion:
    target: str
    value: int | None


@dataclass(frozen=True)
class Span:
    base: int
    length: int
    writable: bool
    readable: bool = True

    def subspan(self, offset: object, count: object) -> Span:
        start, size = _uint(offset), _uint(count)
        if start + size > self.length:
            raise ValueError("Stage 0 span bounds exceeded")
        return replace(self, base=self.base + start, length=size)

    def disjoint(self, other: Span) -> bool:
        return self.base + self.length <= other.base or other.base + other.length <= self.base


def _span(value: object) -> Span:
    if not isinstance(value, Span):
        raise TypeError("Stage 0 expected a span")
    return value


@dataclass(frozen=True)
class _Return:
    value: object


class _UnboundNameError(ValueError):
    def __init__(self, name: str) -> None:
        super().__init__(f"unbound Stage 0 name {name}")
        self.name = name


class PolicyRefusalError(ValueError):
    """The caller must discard the private execution state on policy denial."""


class Machine:
    """Execute only the operations needed for the bounded comparisons."""

    def __init__(self, functions: Mapping[str, Node], arena: bytearray, *, origin: int = 4096) -> None:
        self.functions = functions
        self.arena = arena
        self.origin = _uint(origin, 36)
        self.loans: tuple[Span, ...] = ()
        self.events: list[ByteEvent] = []
        # Each field access follows exactly this many arena events. Descriptor
        # reads carry their span, scalar stores name the caller's place.
        self.field_events: list[tuple[int, Span | None, str]] = []
        # A full live-ID scan visits up to 64 slots and decodes each occupied ID.
        self.remaining = 32768

    def _tick(self) -> None:
        self.remaining -= 1
        if self.remaining < 0:
            raise ValueError("Stage 0 development execution budget exceeded")

    def bounds(self, span: Span) -> slice:
        end = span.base + span.length
        if end > len(self.arena) or span.base < 0 or span.length < 0:
            raise ValueError("Stage 0 span leaves the arena")
        return slice(span.base, end)

    @property
    def descriptor_reads(self) -> list[tuple[Span, str]]:
        return [(span, field) for _, span, field in self.field_events if span is not None]

    @property
    def field_writes(self) -> list[str]:
        return [field for _, span, field in self.field_events if span is None]

    @property
    def reads(self) -> set[int]:
        return {offset for op, offset, _ in self.events if op == "R"}

    @property
    def writes(self) -> set[int]:
        return {offset for op, offset, _ in self.events if op == "W"}

    def _extent(self, span: Span, *, write: bool) -> range:
        self.bounds(span)
        if write and not span.writable:
            raise ValueError("Stage 0 write through read-only span")
        if not write and not span.readable:
            raise ValueError("Stage 0 read through unreadable span")
        return range(span.base, span.base + span.length)

    @contextmanager
    def reserve(self, *batch: Span) -> Generator[None]:
        """Reserve caller ranges together. Writable loans require exclusive access."""
        prior = held = self.loans
        for span in batch:
            self.bounds(span)
            if not span.length:
                continue
            if any((span.writable or other.writable) and not span.disjoint(other) for other in held):
                raise PolicyRefusalError("Stage 0 overlapping caller loans require shared access")
            held = (span, *held)
        self.loans = held
        try:
            yield
        finally:
            self.loans = prior

    def _guard(self, offset: int, *, write: bool) -> None:
        operation = "write" if write else "read"
        if self.origin + offset >= 1 << 36:
            raise PolicyRefusalError(f"Stage 0 {operation} leaves physical memory")
        for loan in self.loans:
            if (write or loan.writable) and 0 <= offset - loan.base < loan.length:
                raise PolicyRefusalError(f"Stage 0 {operation} conflicts with a caller loan at offset {offset}")

    def _load(self, offset: int) -> int:
        self._guard(offset, write=False)
        byte = self.arena[offset]
        self.events.append(("R", offset, byte))
        return byte

    def _store(self, offset: int, byte: int) -> None:
        self._guard(offset, write=True)
        self.arena[offset] = byte
        self.events.append(("W", offset, byte))

    def call(self, name: str, *args: object) -> object:
        fn = self.functions[name]
        frame: Frame = {}
        for param, value in zip(fn["parameters"], args, strict=True):
            binding = value
            if isinstance(value, Ref):
                rep = _OUTPUT_TYPES.get(param["name"])
                if rep is None or param["mode"] != "ref" or param["type"] != rep:
                    raise ValueError("Stage 0 scalar reference binding mismatch")
                _uint(value.value, _WIDTHS[rep])
            elif param["mode"] == "in" and isinstance(value, Span):
                binding = replace(value, writable=False)
            elif isinstance(value, dict) and param["mode"] != "ref":
                binding = MappingProxyType(value) if param["mode"] == "in" else value.copy()
            frame[param["name"]] = binding
        result = self._statement(fn["frame"]["body"], frame)
        if result is None:
            if fn["result_type"] != "Unit":
                raise ValueError(f"{name}: non-unit function fell through")
            return None
        return result.value

    def _match(self, node: Node, frame: Frame) -> _Return:
        arms: dict[str, Node] = {}
        for arm in node["arms"]:
            ctor = arm.get("ctor")
            if (arm["op"] != "branch_arm" or arm.get("pattern_kind") != "constructor_pattern"
                    or not isinstance(ctor, str) or ctor in arms or arm.get("loans_restored") is not True):
                raise ValueError("invalid Stage 0 branch_match arm")
            arms[ctor] = arm
        value = self._expr(node["scrutinee"], frame)
        if isinstance(value, _Conversion):
            if arms.keys() != {"Ok", "Err"} or arms["Err"]["bindings"] != [None]:
                raise ValueError("invalid Stage 0 conversion arms")
            slot, = arms["Ok"]["bindings"]
            if (not isinstance(slot, dict) or slot["slot_kind"] != "int" or slot["type"] != value.target
                    or not isinstance(slot["name"], str) or slot["name"] in frame):
                raise ValueError("invalid Stage 0 conversion binding")
            if value.value is None:
                selected = arms["Err"]
            else:
                selected = arms["Ok"]
                frame = frame | {slot["name"]: value.value}
        elif isinstance(value, str) and value in _STATES:
            if arms.keys() != set(_STATES) or any(arm["bindings"] != [] for arm in arms.values()):
                raise ValueError("invalid Stage 0 slot state arms")
            selected = arms[value]
        else:
            raise ValueError("invalid Stage 0 branch_match scrutinee")
        result = self._statement(selected["body"], frame)
        if result is None:
            raise ValueError("Stage 0 match arm fell through")
        return result

    def _statement(self, node: Node, frame: Frame) -> _Return | None:
        self._tick()
        op = node["op"]
        if op == "seq":
            for stmt in node["stmts"]:
                result = self._statement(stmt, frame)
                if result is not None:
                    return result
        elif op in ("ret", "fail_exit"):
            if node["loans_restored"] is not True or (op == "fail_exit" and node["pending_loans"] != []):
                raise ValueError("Stage 0 return has outstanding loans")
            return _Return(self._expr(node["value"], frame))
        elif op == "branch":
            arm = "then" if _boolean(self._expr(node["cond"], frame)) else "else"
            return self._statement(node[arm], frame)
        elif op == "branch_match":
            return self._match(node, frame)
        elif op == "loop_bounded":
            start = _uint(self._expr(node["start"], frame))
            end = _uint(self._expr(node["end"], frame))
            for index in range(start, end):
                frame[node["iter"]] = index
                result = self._statement(node["body"], frame)
                if result is not None:
                    return result
        elif op in ("val_assign", "cap_move"):
            value = self._expr(node["expr"], frame)
            if (op == "cap_move") != isinstance(value, Span):
                raise ValueError("Stage 0 assignment representation mismatch")
            frame[node["dst"]] = value
        elif op == "cap_spill":
            _span(frame[node["src"]])
        elif op == "place_write":
            place = node["place"]
            if node["operator"] != "=":
                raise ValueError("unsupported Stage 0 update")
            value = self._expr(node["value"], frame)
            if place in ("ring.Generation", "ring.Produced", "ring.Consumed") and isinstance(ring := frame["ring"], dict):
                ring[place.removeprefix("ring.")] = _uint(value, 32)
                self.field_events.append((len(self.events), None, place))
            elif place in _OUTPUT_TYPES and isinstance(cell := frame[place], Ref):
                cell.value = _uint(value, _WIDTHS[_OUTPUT_TYPES[place]])
                self.field_events.append((len(self.events), None, place))
            elif place == "found" and place in frame:
                frame[place] = _boolean(value)
            elif place == "acc" and place in frame:
                frame[place] = _uint(value, 8)
            else:
                raise ValueError("unsupported Stage 0 place")
        elif op == "mem_write":
            span = _span(self._expr(node["cap"], frame)).subspan(self._expr(node["index"], frame), 1)
            byte = _uint(self._expr(node["value"], frame), 8)
            self._store(self._extent(span, write=True).start, byte)
        elif op == "eval_stmt":
            self._expr(node["expr"], frame)
        elif op != "nop":
            raise ValueError(f"unsupported Stage 0 statement {op}")
        return None

    def _expr(self, node: Node, frame: Frame) -> object:
        self._tick()
        op = node["op"]

        def child(key: str) -> object:
            return self._expr(node[key], frame)

        def args() -> list[object]:
            return [self._expr(item, frame) for item in node["args"]]

        if op == "var":
            if node["name"] not in frame:
                raise _UnboundNameError(node["name"])
            value = frame[node["name"]]
            return value.value if isinstance(value, Ref) else value
        if op == "const_nat":
            literal = node["literal"]
            width = _WIDTHS[node["type"]] if "constant" in node else 64
            return _uint(int(literal, 0) if isinstance(literal, str) else literal, width)
        if op == "const_bool":
            return _boolean(node["literal"])
        if op == "const_unit" and node["literal"] is None:
            return None
        if op == "read_field":
            target = child("target")
            if isinstance(target, Mapping):
                return _uint(target[node["field"]], 32)
            span = _span(target)
            self.field_events.append((len(self.events), span, node["field"]))
            if node["field"] == "Length":
                return span.length
            if node["field"] == "CanRead":
                return span.readable
            if node["field"] == "CanWrite":
                return span.writable
        if op == "scalar_unary" and node["operator"] == "!":
            return not _boolean(child("expr"))
        if op == "short_circuit_branch" and node["operator"] == "||":
            return _boolean(child("left")) or _boolean(child("right"))
        if op == "short_circuit_branch" and node["operator"] == "&&":
            return _boolean(child("left")) and _boolean(child("right"))
        if op == "pattern_test":
            if (node.get("pattern_kind") != "constructor_pattern" or node.get("ctor") not in _STATES
                    or node.get("bindings") != []):
                raise ValueError("invalid Stage 0 pattern_test")
            state = child("value")
            if state not in _STATES:
                raise ValueError("invalid Stage 0 slot state")
            return state == node["ctor"]
        if op == "scalar_binary" and node["operator"] in _BINARY:
            result = _BINARY[node["operator"]](_uint(child("left")), _uint(child("right")))
            return result if type(result) is bool else _uint(result)
        if op == "scalar_intrinsic":
            arg, = args()
            target = node["target"]
            if node["intrinsic"] == "From" and target["op"] == "var" and target["name"] in ("u32", "usize"):
                return _uint(arg, _WIDTHS[target["name"]])
            if node["intrinsic"] == "TryFrom" and target["op"] == "var" and target["name"] in ("u8", "u32"):
                rep = target["name"]
                number = _uint(arg, 32 if rep == "u8" else 64)
                return _Conversion(rep, number if number < 1 << _WIDTHS[rep] else None)
            if node["intrinsic"] == "WrappingSub":
                return (_uint(child("target"), 32) - _uint(arg, 32)) % (1 << 32)
            if node["intrinsic"] == "WrappingAdd":
                return (_uint(child("target"), 32) + _uint(arg, 32)) % (1 << 32)
            if node["intrinsic"] == "ShiftLeft":
                return _uint(_uint(child("target"), 32) << _uint(arg, 5), 32)
            if node["intrinsic"] == "ShiftRight":
                return _uint(child("target"), 32) >> _uint(arg, 5)
        if op == "construct_union":
            return node["ctor"]
        if op == "construct_value":
            return (node["ctor"], *args())
        if op == "call_static":
            return self.call(node["callee"], *args())
        if op == "cap_borrow" and node["mode"] in ("in", "ref"):
            return child("expr")
        if op == "cap_attenuate":
            if node["keep_read"] is not True or node["keep_write"] is not False or node["raises_perms"] is not False:
                raise ValueError("Stage 0 expected read-only attenuation")
            return replace(_span(child("cap")), writable=False)
        if op == "cap_narrow":
            if node["bounds_checked"] is not True or node["widens_bounds"] is not False:
                raise ValueError("unchecked Stage 0 narrowing")
            start, size = args()
            return _span(child("cap")).subspan(start, size)
        if op == "cap_disjoint":
            other, = args()
            return _span(child("cap")).disjoint(_span(other))
        if op == "mem_read":
            src = _span(child("cap")).subspan(child("index"), 1)
            return self._load(self._extent(src, write=False).start)
        if op == "mem_fill":
            start, size, byte = args()
            dst = _span(child("cap")).subspan(start, size)
            value = _uint(byte, 8)
            for offset in self._extent(dst, write=True):
                self._store(offset, value)
            return None
        if op == "mem_copyprefix":
            source, count = args()
            src = _span(source).subspan(0, count)
            dst = _span(child("cap")).subspan(0, count)
            if not src.disjoint(dst):
                raise ValueError("overlapping Stage 0 copy")
            # Project the disjoint prefix operation as forward byte pairs.
            source_offsets = self._extent(src, write=False)
            destination_offsets = self._extent(dst, write=True)
            for read, write in zip(source_offsets, destination_offsets, strict=True):
                self._store(write, self._load(read))
            return None
        raise ValueError(f"unsupported Stage 0 expression {op}")


def _packet_result(value: object, dst: Span) -> tuple[int, int, dict[str, int]]:
    match value:
        case ("Ok", ("ValidatedPacket", copied, Span() as view)):
            count = _uint(copied)
            if view != Span(dst.base + 4, count, False) or count > 4:
                raise ValueError("Stage 0 returned a misdirected or writable payload view")
            error = 0
        case ("Err", str(reason)) if reason in _ERRORS:
            count, error, view = 0, _ERRORS[reason], dst
        case _:
            raise ValueError("Stage 0 invalid packet result")
    # The scalar ABI encodes an error with an invalid descriptor over dst.
    return error, count, {"base": view.base, "cursor": view.base, "length": view.length,
                          "tag": int(not error), "perm_read": int(not error), "perm_write": 0}


def _packet_case(
    functions: Mapping[str, Node], case: Node, *, expected_difference: str | None = None,
) -> list[ByteEvent]:
    name = case["case"]
    data, before = bytes.fromhex(case["input"]), bytes.fromhex(case["before"])
    dst = Span(64, len(before), True)
    packet = Span(68 if name == "overlap" else 128, len(data), False)
    arena = bytearray(136)
    machine = Machine(functions, arena)
    dst_slice = machine.bounds(dst)
    pkt_slice = machine.bounds(packet)
    arena[dst_slice], arena[pkt_slice] = before, data
    if arena[dst_slice] != before:
        raise ValueError("inconsistent overlapping packet inputs")
    with machine.reserve(packet):
        result = machine.call("PrepareAndValidatePacket", dst, packet)
    error, copied, view = _packet_result(result, dst)
    mismatches = []
    if expected_difference is not None:
        key = expected_difference.removeprefix("view.")
        changed = {"cursor": packet.base + 4, "perm_write": 1}[key]
        if error or view[key] == changed or case["view"][key] != changed:
            raise ValueError(f"Stage 0 packet {name}: control did not change {expected_difference}")
        view = view | {key: changed}
        mismatches.append(expected_difference)
    observed = {"error": error, "copied": copied, "view": view, "after": arena[dst_slice].hex(),
                "input": arena[pkt_slice].hex(), "backing_reads": sorted(machine.reads),
                "backing_writes": sorted(machine.writes), "mismatches": mismatches}
    for key, value in observed.items():
        if json.dumps(case[key], sort_keys=True) != json.dumps(value, sort_keys=True):
            raise ValueError(f"Stage 0 packet {name}: {key} differs from the retained Sail call")
    return machine.events


def expected_packet_memory(calls: list[Node]) -> dict[str, list[ByteEvent]]:
    """Derive the bounded arena operations from entry bytes, independently of either execution."""
    if tuple(case["case"] for case in calls) != PACKET_CASES:
        raise ValueError("packet comparison requires the complete first-slice call inventory")
    result: dict[str, list[ByteEvent]] = {}
    for case in calls:
        name = case["case"]
        packet, before = bytes.fromhex(case["input"]), bytes.fromhex(case["before"])
        dst, src = 64, 68 if name == "overlap" else 128
        if src + len(packet) > 136 or dst + len(before) > 136:
            raise ValueError(f"packet {name} leaves the first-slice arena")
        events: list[ByteEvent] = []
        result[name] = events
        if len(before) < 8 or len(packet) < 4 or dst + len(before) > src:
            continue
        events.extend(("W", dst + i, 0) for i in range(8))
        events.extend(("R", src + i, packet[i]) for i in range(4))
        magic, length, checksum, flags = packet[:4]
        if magic != 0x56 or flags != 1 or length > 4 or 4 + length > len(packet):
            continue
        actual = 0x5A ^ length
        for i in range(4, 4 + length):
            events.append(("R", src + i, packet[i]))
            actual ^= packet[i]
        if actual != checksum:
            continue
        events.extend(("W", dst + i, packet[i]) for i in range(4))
        for i in range(4, 4 + length):
            events.extend((("R", src + i, packet[i]), ("W", dst + i, packet[i])))
    return result


def packet_checks(functions: Mapping[str, Node], calls: list[Node]) -> dict[str, list[ByteEvent]]:
    expected = expected_packet_memory(calls)
    observed: dict[str, list[ByteEvent]] = {}
    for name, case in zip(PACKET_CASES, calls, strict=True):
        observed[name] = _packet_case(functions, case)
        if observed[name] != expected[name]:
            raise ValueError(f"Stage 0 packet {name}: ordered backing accesses differ")
    arena = bytearray(10)
    machine = Machine(functions, arena)
    dst = Span(0, len(arena), True)
    machine.call("WritePacket8", dst, *range(1, 9))
    if arena != bytes(range(1, 9)) + bytes(2):
        raise ValueError("Stage 0 packet writer disagrees with the input bytes")
    arena[:] = b"\xaa" * len(arena)
    if machine.call("PrepareSliceHeader", dst) != Span(0, 4, False) or arena != b"V\0\0\1" + bytes(6):
        raise ValueError("Stage 0 slice header initialization or view differs")
    return observed


def packet_control(
    functions: Mapping[str, Node], calls: list[Node], altered: list[Node], case: str, difference: str,
) -> None:
    """Require the named view mismatch for the same inputs as the accepted call."""
    if not altered or len(altered) > len(calls) or altered[-1]["case"] != case:
        raise ValueError("Stage 0 packet control uses the wrong case")
    for reference, candidate in zip(calls[:len(altered)], altered, strict=True):
        if any(candidate[key] != reference[key] for key in ("case", "input", "before")):
            raise ValueError("Stage 0 packet control changes its inputs")
        _packet_case(functions, candidate, expected_difference=difference if candidate["case"] == case else None)


def packet_boundary_checks(functions: Mapping[str, Node]) -> dict[str, int]:
    """Exercise adjacent and overlapping spans, scrubbing and suffix preservation on raw IR."""
    counts: dict[str, int] = {}
    dst = Span(16, 10, True)
    for length in range(5):
        payload = bytes.fromhex("00ffab57")[:length]
        checksum = 0x5A ^ length
        for byte in payload:
            checksum ^= byte
        packet = bytes((0x56, length, checksum, 1)) + payload
        left, right = dst.base - len(packet), dst.base + dst.length
        for base, data, reason in (
            (left, packet, "success"), (right, packet, "success"),
            (left + 1, packet, "FramingShort"), (right - 1, packet, "FramingShort"),
            (right, packet[:-1], "LengthOutOfBounds" if length else "FramingShort"),
            (right, packet[:2] + bytes([checksum ^ 1]) + packet[3:], "ChecksumRejected"),
            (right, bytes((0x56, 255, checksum, 0)) + payload, "BadMagicOrFlags"),
        ):
            arena = bytearray(b"\xa5" * 40)
            arena[base:base + len(data)] = data
            expected = arena.copy()
            reads: set[int] = set()
            writes: set[int] = set()
            if reason != "FramingShort":
                read_size = len(data) if reason in ("success", "ChecksumRejected") else 4
                reads.update(range(base, base + read_size))
                writes.update(range(dst.base, dst.base + 8))
                expected[dst.base:dst.base + 8] = packet.ljust(8, b"\0") if reason == "success" else bytes(8)
            machine = Machine(functions, arena)
            result = machine.call("PrepareAndValidatePacket", dst, Span(base, len(data), False))
            error, copied, _ = _packet_result(result, dst)
            if ((error, copied) != (_ERRORS.get(reason, 0), length if reason == "success" else 0)
                    or arena != expected or machine.reads != reads or machine.writes != writes):
                raise ValueError(f"Stage 0 packet boundary mismatch for {reason} at length {length}, base {base}")
            counts[reason] = counts.get(reason, 0) + 1
    return counts


def copy_entry_checks(functions: Mapping[str, Node], *, schema2: bool = False) -> dict[str, list[str]]:
    """Check missing rights and, for executable constants, one-byte truncation."""
    results: dict[str, list[str]] = {}
    for name in ("Submit", "Take"):
        outcomes: list[str] = []
        for readable, writable in ((False, False), (False, True), (True, False), (True, True)):
            ring = {"Generation": 1, "Produced": 1, "Consumed": 0}
            before = ring.copy()
            short = schema2 and readable and writable
            meta = Span(0, 1023 if short else 1024, writable, readable)
            staging = Span(1024, 262144, name == "Submit")
            caller = Span(263168, 1, name == "Take")
            first, second = (Ref(42), Ref(77)) if schema2 else (42, 77)
            args = (1, 7, 0, caller, 1, 1, first) if name == "Submit" else (caller, 1, first, second)
            machine = Machine(functions, bytearray(263169))
            fields = ["CanRead"]
            if readable:
                fields.append("CanWrite")
            if readable and writable:
                fields.append("Length")
            try:
                result = machine.call(name, ring, meta, staging, *args)
            except _UnboundNameError as error:
                if schema2 or not (readable and writable and error.name == "META_BYTES"):
                    raise
                outcomes.append("blocked_at_META_BYTES")
            else:
                if result is not False or (readable and writable and not short):
                    raise ValueError(f"Stage 0 {name}: wrong metadata permission verdict")
                if short:
                    outcomes.append("refused_short_metadata")
                else:
                    outcomes.append("refused_" + ("read_only" if readable else "write_only" if writable else "no_rights"))
            if (machine.descriptor_reads != [(meta, field) for field in fields]
                    or machine.reads or machine.writes or machine.field_writes or ring != before):
                raise ValueError(f"Stage 0 {name}: unexpected metadata guard effects")
        results[name] = outcomes
    return results


def copy_guard_checks(functions: Mapping[str, Node]) -> dict[str, int]:
    """Check generation and empty-queue refusals before metadata access."""
    counts: dict[str, int] = {}
    for name, gen, produced, consumed, args in (
        ("CanSubmit", 0, 0, 0, (0, 1, 0, 1, 1)),
        ("CanSubmit", 1, 0, 0, (2, 1, 0, 1, 1)),
        ("CanTake", 1, 0, 0, (1,)),
        ("CanTake", 1, 255, 255, (1,)),
    ):
        ring = {"Generation": gen, "Produced": produced, "Consumed": consumed}
        before = ring.copy()
        arena = bytearray(b"\xa5" * 1024)
        machine = Machine(functions, arena)
        result = machine.call(name, ring, Span(0, len(arena), False), *args)
        if result is not False or machine.reads or machine.writes or ring != before:
            raise ValueError(f"Stage 0 {name}: guard failed to reject before metadata access")
        counts[name] = counts.get(name, 0) + 1
    return counts


def _transition_inputs() -> Iterator[tuple[str, tuple[object, ...], object]]:
    for index, state in enumerate(_STATES):
        yield "SlotStateCode", (state,), index
        for target in _STATES:
            for readers in (0, 1, 0xFFFFFFFF):
                enabled = target == _STATES[(index + 1) % len(_STATES)] and (state != "Terminal" or readers == 0)
                args = (state, target, readers)
                yield "CanTransitionSlot", args, enabled
                yield "StepSlotTransition", args, target if enabled else state
    for value in range(256):
        yield "SlotIndex", (value,), value % 64
        yield "ViewValid", (value, 0), value <= 64
        yield "LowByte", (value,), value
    for value in (256, 0xFFFFFFFF):
        yield "LowByte", (value,), value % 256
    for value in (0, 1, 0xFFFFFFFF, 1 << 32, (1 << 64) - 1):
        yield "UsizeToU32", (value,), value if value < 1 << 32 else 0
    for op, limit in enumerate((4096, 4096, 0, 64, 0)):
        yield "PayloadLimit", (op,), limit


_WORDS: Final = (0, 0x87654321, 0xFFFFFFFF)
COPY_TRANSITION_CASES: Final = dict(Counter(name for name, _, _ in _transition_inputs())) | {"WriteU32": len(_WORDS)}


def copy_transition_checks(functions: Mapping[str, Node]) -> dict[str, int]:
    """Compare schema 2 match arms, state transitions, conversions and byte stores."""
    counts: Counter[str] = Counter()
    for name, args, expected in _transition_inputs():
        actual = Machine(functions, bytearray()).call(name, *args)
        if type(actual) is not type(expected) or actual != expected:
            raise ValueError(f"Stage 0 {name}{args}: unexpected result")
        counts[name] += 1
    for word in _WORDS:
        arena = bytearray(b"\xa5" * 8)
        machine = Machine(functions, arena)
        result = machine.call("WriteU32", Span(1, 6, True), 1, word)
        expected_bytes = word.to_bytes(4, "little")
        if (result is not None or arena != b"\xa5\xa5" + expected_bytes + b"\xa5\xa5"
                or machine.events != [("W", i, byte) for i, byte in enumerate(expected_bytes, 2)]):
            raise ValueError("Stage 0 little-endian write differs")
        counts["WriteU32"] += 1
    return dict(counts)


def copy_checks(functions: Mapping[str, Node]) -> dict[str, int]:
    """Exercise the copy routines shared by both export schemas."""
    counts: dict[str, int] = {}

    def check(name: str, *args: object, expected: object, arena: bytearray | None = None) -> Machine:
        machine = Machine(functions, bytearray() if arena is None else arena)
        value = machine.call(name, *args)
        if type(value) is not type(expected) or value != expected:
            raise ValueError(f"Stage 0 {name}: unexpected result")
        counts[name] = counts.get(name, 0) + 1
        return machine

    for produced in range(256):
        for consumed in range(256):
            check("RingOccupancy", produced, consumed, expected=(produced - consumed) % 256)
    for produced, consumed in ((0, 0xFFFFFFFF), (0xFFFFFFFF, 256)):
        check("RingOccupancy", produced, consumed, expected=(produced - consumed) % 256)
    for op in (5, 0xFFFFFFFF):
        check("PayloadLimit", op, expected=0)
    for generation, produced, accepted in ((0, 7, False), (2, 8, False), (2, 7, True)):
        ring = {"Generation": 1, "Produced": produced, "Consumed": 7}
        expected_ring = ring | {"Generation": generation if accepted else 1}
        check("InitGeneration", ring, generation, expected=accepted)
        if ring != expected_ring:
            raise ValueError("Stage 0 generation update changed the wrong fields")
    for code in range(256):
        check("DecodeSlotState", code, expected=_STATES[code] if code < len(_STATES) else "Free")
    data = bytes.fromhex("deadbeef0192")
    for offset in (0, 1, 2):
        read = check("ReadU32", Span(0, len(data), False), offset, arena=bytearray(data),
                     expected=int.from_bytes(data[offset:offset + 4], "little"))
        if read.reads != set(range(offset, offset + 4)) or read.writes:
            raise ValueError("Stage 0 little-endian read footprint differs")
    # Include the full final staging slot, with guard bytes outside both spans.
    staging = bytes(i % 251 for i in range(262144))
    for source, offset, count in ((data, 0, 0), (data, 3, 1), (data, 1, 4),
                                  (data, 0, len(data)), (staging, 258048, 4096)):
        capacity = max(8, count)
        arena = bytearray(b"\x99" + source + b"\x99" * (capacity + 1))
        expected = arena.copy()
        base = 1 + len(source)
        expected[base:base + count] = source[offset:offset + count]
        copy = check("CopyStagedPrefix", Span(base, capacity, True), Span(1, len(source), False), offset, count,
                     expected=None, arena=arena)
        if (arena != expected or copy.reads != set(range(1 + offset, 1 + offset + count))
                or copy.writes != set(range(base, base + count))):
            raise ValueError("Stage 0 staged prefix contents or footprint differ")
    return counts
