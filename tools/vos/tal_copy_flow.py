# SPDX-License-Identifier: Apache-2.0
"""Replay the [installed copy calls](../../docs/implementation/contracts/production-admission.md#payload-flow-through-installed-copy-calls).

Public inputs select a single path. Payload bytes are opaque symbols, including
after storage. Only identity on a byte and the reviewed staging path are allowed.
"""

from dataclasses import dataclass, field, replace
from itertools import product
from typing import TYPE_CHECKING, Any, Final

from vos import composition_copy_activation as activation
from vos import (
    copy_activation,
    copy_authority,
    copy_returns,
    copy_service,
    tal_copy_decode,
    tal_copy_origins,
)
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from collections.abc import Iterator

_STACK: Final = "service_stack"
_MASK: Final = (1 << 64) - 1
_MAX_STEPS: Final = 200_000
_INIT, _SUBMIT, _TAKE = copy_activation.CALLS


@dataclass(frozen=True)
class Byte:
    position: int


@dataclass(frozen=True)
class _Address:
    role: str
    offset: int


@dataclass(frozen=True)
class _Link:
    resume: int


type _Word = int | Byte | _Address | _Link
type Effect = tuple[str, int, int, int | Byte]
type Access = tuple[Effect, ...]
type _Cells = dict[int, tuple[int, _Word]]


def _public(value: _Word, use: str) -> int:
    if isinstance(value, int):
        return value
    raise ValueError(f"expected public scalar for {use}")


def _extend(value: int) -> int:
    return (((value & 0xffffffff) ^ (1 << 31)) - (1 << 31)) & _MASK


def _alu(word: tal_copy_decode.Word, registers: list[_Word]) -> int | Byte:
    op, args = word.op, word.args
    if op == "lui":
        return _extend(args[1] << 12)
    if not word.reads:
        raise ValueError(f"unsupported copy operation {op}")
    first = registers[args[1]]
    if isinstance(first, Byte) and op == "andi" and args[2] == 255:
        return first
    x = _public(first, op)
    y = args[2] if len(word.reads) == 1 else _public(registers[args[2]], op)
    match op:
        case "addi":
            return (x + y) & _MASK
        case "addw" | "addiw":
            return _extend(x + y)
        case "subw":
            return _extend(x - y)
        case "sub":
            return (x - y) & _MASK
        case "andi":
            return x & y
        case "xor" | "xori":
            return (x ^ y) & _MASK
        case "slli":
            return (x << y) & _MASK
        case "srl" | "srli":
            return x >> (y & 63)
        case "sltu" | "sltiu":
            return int(x < (y & _MASK))
        case "mul":
            return (x * y) & _MASK
        case _:
            raise ValueError(f"unsupported copy operation {op}")


@dataclass
class Run:
    path: list[int] = field(default_factory=list)
    effects: list[Effect] = field(default_factory=list)
    fences: list[tuple[int, int, int]] = field(default_factory=list)
    peak: int = 0
    spills: int = 0
    reloads: int = 0
    result: int = 0


@dataclass
class Machine:
    code: dict[int, tal_copy_decode.Word]
    grants: copy_authority.Grants
    maximum: int
    capacity: int
    cells: _Cells = field(default_factory=dict)

    def __post_init__(self) -> None:
        roles = {_STACK, *(s for signature in activation._CALLS.values() for s in signature.values())}
        end = 0
        if not roles <= self.grants.keys():
            raise ValueError("incomplete copy data grants")
        for role in sorted(roles, key=lambda key: self.grants[key].base):
            grant = self.grants[role]
            permission = {_STACK: 9, "payload": 1}.get(role, 2)
            if (grant.permissions != permission or grant.cursor != grant.base or grant.sentry
                    or grant.size <= 0 or grant.base < end or grant.base + grant.size > 1 << 36):
                raise ValueError(f"invalid or overlapping copy grant for {role}")
            end = grant.base + grant.size
        if not 0 < self.capacity <= 256 or not 0 < self.maximum <= 65536:
            raise ValueError("invalid ring geometry")

    def _offset(self, pointer: _Word, delta: int, width: int = 0) -> _Address:
        if not isinstance(pointer, _Address) or pointer.role not in self.grants:
            raise ValueError("memory base lacks a copy grant")
        role = pointer.role
        grant = self.grants[role]
        offset = pointer.offset + delta
        if (offset < 0 or offset + width > grant.size
                or (width and (grant.base + offset) % width)):
            raise ValueError(f"unaligned or out-of-bounds copy access to {role}")
        return _Address(role, offset)

    def _external(self, name: str, role: str, offset: int, op: str, width: int) -> bool:
        """Only payload cells may contain symbols. Reject padding and wrong-width accesses."""
        if role != "ring":
            allowed = {"payload": "lbu", "destination": "sb", "length": "sd", "signal": "sw", "request": "sw"}
            if allowed.get(role) != op or (role not in ("payload", "destination") and offset):
                raise ValueError(f"unexpected {op} on {role}")
            return role in ("payload", "destination")
        if offset < 16:
            if op not in tal_copy_origins.HEADER_ACCESS[name].get(offset, ()):
                raise ValueError("unexpected ring header access")
            return False
        index, member = divmod(offset - 16, 24 + self.maximum)
        if index >= self.capacity:
            raise ValueError("access beyond last ring slot")
        if member < 24:
            if (width != (4 if member < 16 else 8) or op not in ("lw", "sw", "ld", "sd")
                    or (name == _INIT and not op.startswith("s"))):
                raise ValueError("unexpected slot metadata access")
            return False
        if (name, op) not in ((_SUBMIT, "sb"), (_TAKE, "lbu")):
            raise ValueError("unexpected slot payload access")
        return True

    def _memory(self, name: str, word: tal_copy_decode.Word, registers: list[_Word],
                stack: _Cells, run: Run) -> _Word:
        op = word.op
        swap = op == "amoswap.w.aqrl"
        reg, imm, base = word.args
        width = copy_authority._WIDTH[op]
        pointer = self._offset(registers[base], 0 if swap else imm, width)
        role, offset = pointer.role, pointer.offset
        address = self.grants[role].base + offset
        local = role == _STACK
        symbol = not local and self._external(name, role, offset, op, width)
        cells = stack if local else self.cells
        result: _Word = 0
        if not op.startswith("s"):
            cell = cells.get(address)
            if cell is None or cell[0] != width:
                raise ValueError(f"uninitialized or mismatched {role} load")
            result = cell[1]
            if ((op == "lc") != isinstance(result, (_Address, _Link))
                    or isinstance(result, Byte) != symbol):
                raise ValueError("incorrect copy reload type")
            if not local and isinstance(result, (int, Byte)):
                run.effects.append(("R", address, width, result))
            if op == "lc":
                run.reloads += 1
            if op == "lw" or swap:
                result = _extend(_public(result, "word load"))
        if op.startswith("s") or swap:
            value = registers[imm if swap else reg]
            if op == "sc":
                if not local or not isinstance(value, (_Address, _Link)):
                    raise ValueError("expected private tagged spill")
                run.spills += 1
            elif isinstance(value, int):
                value &= (1 << (8 * width)) - 1
            elif not isinstance(value, Byte):
                raise ValueError("authority in scalar store")
            if symbol != isinstance(value, Byte):
                raise ValueError("copy payload source or destination differs")
            if not local and isinstance(value, (int, Byte)):
                run.effects.append(("W", address, width, value))
            # Each accepted load consumes exactly one whole previous store.
            # Invalidate the entire value on even a partial overwrite.
            for size in (1, 4, 8):
                at = address & -size
                for start in range(at, address + width, size):
                    if start in cells and cells[start][0] == size:
                        del cells[start]
            cells[address] = width, value
        return result

    def _parameters(self, name: str) -> dict[int, str]:
        return activation._CALLS[name]

    def _write_register(self, step: int, register: int, value: _Word) -> None:
        """Observation point after the decoded write, indexed from the call's first instruction."""

    def call(self, name: str, entry: int, scalars: dict[int, int], steps: int, peak: int) -> Run:
        """Start a fresh stack for each protected entry. Preserve only shared data."""
        run = Run()
        for _ in self.accesses(name, entry, scalars, steps, peak, run):
            pass
        return run

    def accesses(self, name: str, entry: int, scalars: dict[int, int], steps: int, peak: int,
                 run: Run) -> Iterator[Access]:
        """Suspend after each external scalar memory instruction, keeping an exchange indivisible."""
        stack: _Cells = {}
        top = self.grants[_STACK].size
        registers: list[_Word] = [0] * 32
        links = [_Link(-1)]
        registers[1], registers[2] = links[0], _Address(_STACK, top)
        for reg, n in scalars.items():
            if reg not in range(10, 18) or type(n) is not int or not 0 <= n <= _MASK:
                raise ValueError("invalid copy scalar argument")
            registers[reg] = n
        for reg, role in self._parameters(name).items():
            registers[reg] = _Address(role, 0)
        pc = entry
        while links:
            if len(run.path) >= min(steps, _MAX_STEPS):
                raise ValueError("copy instruction budget exhausted")
            if pc not in self.code:
                raise ValueError("copy path leaves installed code")
            run.path.append(pc)
            word = self.code[pc]
            op, args = word.op, word.args
            pc += 4
            value: _Word = 0
            if op in copy_authority._WIDTH:
                before = len(run.effects)
                value = self._memory(name, word, registers, stack, run)
                if before != len(run.effects):
                    yield tuple(run.effects[before:])
            elif op == "cmove":
                value = registers[args[1]]
            elif op in ("cincoffset", "cincoffsetimm"):
                delta = args[2] if op == "cincoffsetimm" else _public(registers[args[2]], "address")
                if delta >= 1 << 63:
                    delta -= 1 << 64
                value = self._offset(registers[args[1]], delta)
            elif op == "cjal":
                if word.dest:
                    if word.dest != 1:
                        raise ValueError("invalid direct copy call")
                    value = _Link(pc)
                    links.append(value)
                pc = args[1]
            elif op == "cjalr":
                link = registers[1]
                if args != (0, 1, 0) or not isinstance(link, _Link) or link != links.pop():
                    raise ValueError("incorrect copy return")
                pc = link.resume
            elif op in copy_returns._BRANCH:
                x, y = (_public(registers[r], "branch") for r in args[:2])
                if {"beq": x == y, "bne": x != y, "bltu": x < y, "bgeu": x >= y}[op]:
                    pc = args[2]
            elif op == "fence":
                run.fences.append((len(run.effects), args[0], args[1]))
            else:
                value = _alu(word, registers)
            if word.dest == 2:
                old = registers[2]
                if (not isinstance(old, _Address) or not isinstance(value, _Address)
                        or value.role != _STACK or top - value.offset > peak):
                    raise ValueError("copy stack budget or origin differs")
                if value.offset > old.offset:
                    floor = self.grants[_STACK].base + value.offset
                    stack = {a: v for a, v in stack.items() if a >= floor}
                run.peak = max(run.peak, top - value.offset)
            if word.dest:
                registers[word.dest] = value
                self._write_register(len(run.path) - 1, word.dest, value)
        if registers[2] != _Address(_STACK, top):
            raise ValueError("unrestored copy stack")
        run.result = _public(registers[10], "return")


def data_grants(slots: dict[str, dict[str, int]]) -> copy_authority.Grants:
    return {role: activation._Grant(row["base"], row["bytes"], row["permission_code"], row["cursor"])
            for role, row in slots.items() if role == _STACK or any(
                role in args.values() for args in activation._CALLS.values())}


def _ordering(name: str, run: Run, ring: int) -> None:
    """Count external effects on each side of every successful adapter fence."""
    n = len(run.effects)
    positions = {_INIT: (0, 3), _SUBMIT: (0, 2, n - 4, n - 3, n - 1), _TAKE: (0, 2, n - 1, n)}
    if run.fences != [(index, 3, 3) for index in positions[name]]:
        raise ValueError("missing or misplaced copy ordering fence")
    if name != _INIT and [row[:3] for row in run.effects[:2]] != [("R", ring, 1), ("R", ring + 1, 1)]:
        raise ValueError("expected fenced copy cursor snapshot")
    if name == _SUBMIT and [row[:3] for row in run.effects[-4:-1]] != [
            ("W", ring, 1), ("R", ring + 4, 4), ("W", ring + 4, 4)]:
        raise ValueError("expected fenced publication and signal exchange")
    if name == _TAKE and run.effects[-1][:3] != ("W", ring + 1, 1):
        raise ValueError("expected fenced consumption")


def normal(machine: Machine, entries: dict[str, int], bounds: dict[str, dict[str, int]],
           config: copy_service.Config) -> dict[str, Run]:
    """Specialize the one unconstrained byte only when comparing with the public oracle."""
    grants = machine.grants
    ring = grants["ring"].base
    machine.cells[grants["payload"].base] = 1, Byte(0)
    expected = copy_authority._expected(grants, config)
    runs = {}
    arguments = {_INIT: {11: config.generation},
                 _SUBMIT: {11: config.generation, 12: 7, 13: 0, 15: 1, 16: 1}, _TAKE: {12: 1}}
    for name in copy_activation.CALLS:
        key = "_start" if name == _INIT and "_start" in entries else name
        limit = bounds[key]
        run = machine.call(name, entries[key], arguments[name], limit["instructions"], limit["stack_bytes"])
        observed = []
        for kind, address, width, value in run.effects:
            if isinstance(value, Byte) and value.position:
                raise ValueError("wrong symbolic payload position")
            if kind == "W" or not ring <= address < ring + 40 or (name == _SUBMIT and address == ring + 4):
                observed.append((kind, address, width, 123 if isinstance(value, Byte) else value))
        if run.result != 1 or observed != expected[name]:
            raise ValueError(f"unexpected public effects or refusal for {name}")
        _ordering(name, run, ring)
        runs[name] = run
    if machine.cells.get(grants["destination"].base) != (1, Byte(0)):
        raise ValueError("symbolic copy did not reach its destination")
    return runs


def lifecycle(machine: Machine, entries: dict[str, int], bounds: dict[str, dict[str, int]],
              config: copy_service.Config) -> dict[str, dict[str, int]]:
    """Check [generated slot histories](../../docs/implementation/contracts/production-admission.md#publication-and-consumption-at-wrap).

    Each call starts with a fresh synthetic ring under the same grants.
    Leave unrelated slots uninitialized so even a stray read is a finding.
    """
    grants = machine.grants
    ring = grants["ring"].base
    source = grants["payload"].base
    free, writing, submitted, accepted, terminal, reclaimed = (copy_service.STATES.index(name) for name in (
        "Free", "Writing", "Submitted", "Accepted", "Terminal", "Reclaimed"))
    states = (*range(len(copy_service.STATES)), 0xffffffff)
    cursors = config.capacity - 1, config.span - 1
    counts = {name: {"accepted": 0, "refused": 0} for name in (_SUBMIT, _TAKE)}
    budget = _MAX_STEPS
    for name, cursor, state, readers, valid, armed in product(counts, cursors, states, (0, 1), (0, 1), (0, 1)):
        next_index = (cursor + 1) % config.span
        head = cursor if name == _SUBMIT else next_index
        slot = ring + 16 + (cursor % config.capacity) * (24 + config.maximum)
        request = 0x80000000 + cursor
        new, old = Byte(0), Byte(1)
        cells: _Cells = {
            ring: (1, head), ring + 1: (1, cursor), ring + 4: (4, armed), ring + 8: (4, config.generation),
            slot: (4, state), slot + 4: (4, readers), slot + 8: (4, valid),
            slot + 12: (4, request if name == _TAKE else 0), slot + 16: (8, 1),
            slot + 24: (1, old), source: (1, new),
        }
        expected: list[Effect] = [("R", ring, 1, head), ("R", ring + 1, 1, cursor)]
        if name == _SUBMIT:
            args = {11: config.generation, 12: request, 13: 0, 15: 1, 16: 1}
            expected.extend([("R", ring + 8, 4, config.generation), ("R", slot, 4, state)])
            if state != free:
                expected.append(("R", slot, 4, state))
            if state in (free, reclaimed):
                expected.append(("R", slot + 4, 4, readers))
            ok = state in (free, reclaimed) and not readers
            if ok:
                expected.extend([
                    ("W", slot, 4, free), ("W", slot + 12, 4, request), ("W", slot + 8, 4, 0),
                    ("R", slot, 4, free), ("W", slot, 4, writing),
                    ("R", source, 1, new), ("W", slot + 24, 1, new), ("W", slot + 16, 8, 1),
                    ("W", slot + 8, 4, 1), ("R", slot, 4, writing), ("W", slot, 4, submitted),
                    ("W", ring, 1, next_index), ("R", ring + 4, 4, armed), ("W", ring + 4, 4, 0),
                    ("W", grants["signal"].base, 4, armed),
                ])
        else:
            args = {12: 1}
            expected.append(("R", slot, 4, state))
            if state == submitted:
                expected.append(("R", slot + 8, 4, valid))
                if valid:
                    expected.append(("R", slot + 4, 4, readers))
            ok = state == submitted and bool(valid) and not readers
            if ok:
                expected.extend([
                    ("R", slot + 16, 8, 1), ("R", slot, 4, submitted), ("R", slot + 8, 4, 1),
                    ("W", slot, 4, accepted), ("W", slot + 4, 4, 1),
                    ("R", slot + 16, 8, 1), ("R", slot + 16, 8, 1),
                    ("R", slot + 24, 1, old), ("W", grants["destination"].base, 1, old),
                    ("R", slot + 16, 8, 1), ("W", grants["length"].base, 8, 1),
                    ("R", slot + 12, 4, request), ("W", grants["request"].base, 4, request),
                    ("W", slot + 4, 4, 0), ("R", slot, 4, accepted), ("W", slot, 4, terminal),
                    ("R", slot, 4, terminal), ("R", slot + 4, 4, 0), ("W", slot, 4, reclaimed),
                    ("W", ring + 1, 1, next_index),
                ])
        limit = bounds[name]
        run = replace(machine, cells=cells).call(name, entries[name], args, min(budget, limit["instructions"]),
                                                 limit["stack_bytes"])
        budget -= len(run.path)
        if run.result != int(ok) or run.effects != expected:
            raise ValueError(f"wrong {name} lifecycle effects at {cursor}, {state=}, {readers=}, {valid=}, {armed=}")
        if ok:
            _ordering(name, run, ring)
        elif run.fences != [(0, 3, 3), (2, 3, 3)]:
            raise ValueError(f"wrong {name} refusal fences")
        counts[name]["accepted" if ok else "refused"] += 1
    return counts


def installed(record: dict[str, Any], config: copy_service.Config,
              bounds: dict[str, dict[str, int]], code: dict[int, tal_copy_decode.Word]) -> tuple[dict[str, Any], Machine]:
    """Use the [reconstructed client and switcher](roster_copy.py#inspect) and the local cost verdict."""
    base = record["regions"][".text.copy-service"]["address"]
    entries = record["entries"]
    if (entries["_start"] != base or code[base].op != "cjal"
            or code[base].args != (0, entries[_INIT])):
        raise ValueError("incorrect copy initializer prefix")
    rows = record["wiring"]["grants"]
    slots = {row["role"]: row for row in rows}
    if len(slots) != len(rows):
        raise ValueError("duplicate copy grant")
    grants = data_grants(slots)
    machine = Machine(code, grants, config.maximum, config.capacity)
    runs = normal(machine, entries, bounds, config)
    expected = copy_authority._expected(grants, config)
    results = {}
    for (name, run), observed in zip(runs.items(), record["observed_calls"], strict=True):
        if (observed["entry"] != name or observed["outcome"] != "return"
                or observed["sentry"]["cursor"] != run.path[0]
                or observed["stack_displacement_bytes"] != run.peak
                or observed["capability_loads"] != run.reloads or observed["capability_stores"] != run.spills
                or observed["public_effects"] != [list(row) for row in expected[name]]):
            raise ValueError(f"symbolic replay disagrees with recorded {name}")
        results[name] = {"instructions": len(run.path), "stack_bytes": run.peak,
                         "ordering_fences": len(run.fences),
                         "capability_loads": run.reloads, "capability_stores": run.spills,
                         "external_reads": sum(kind == "R" for kind, *_ in run.effects),
                         "external_writes": sum(kind == "W" for kind, *_ in run.effects),
                         "relative_path_sha256": digest_bytes(b"".join(
                             (pc - base).to_bytes(4, "little") for pc in run.path))}
    return {"scope": "one arbitrary payload byte with the installed public arguments",
            "calls": results, "all_paths_checked": False,
            "synthetic_slot_cases": lifecycle(machine, entries, bounds, config)}, machine
