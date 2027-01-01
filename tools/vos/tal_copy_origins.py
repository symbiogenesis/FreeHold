# SPDX-License-Identifier: Apache-2.0
"""Offline [copy argument analysis](../../docs/implementation/contracts/production-admission.md#copy-arguments-across-branches).

Run after the [cost and private alias checks](tal_copy_cost.py#check).
Each public entry starts separately. A point includes the entire direct
call string so different invocations need not borrow the same objects.
"""

from collections import deque
from dataclasses import dataclass
from enum import Enum, auto
from typing import TYPE_CHECKING

from vos import composition_copy_activation as activation
from vos import copy_envelope, copy_returns, tal_copy_induction, tal_copy_window
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from collections.abc import Callable

    from vos.copy_service import Config
    from vos.tal_copy_certificate import Certificate
    from vos.tal_copy_cost import Checked, Plan
    from vos.tal_copy_decode import Word


class _Kind(Enum):
    PUBLIC = auto()
    LENGTH = auto()
    SECRET = auto()
    LINK = auto()


class _Field(Enum):
    """Scalar identity within one [request](../../docs/implementation/contracts/production-admission.md#request-identity-through-the-copy-guards).

    A word field names its low 32 bits. The length becomes checked only
    on the successful edge of the comparison with the operation limit.
    """

    REQUEST = auto()
    OPERATION = auto()
    EXTENT = auto()
    LENGTH = auto()
    CHECKED = auto()
    CAPACITY = auto()
    SLOT_REQUEST = auto()
    TAIL = auto()
    CHECKED_CAPACITY = auto()

    @property
    def width(self) -> int:
        return 4 if self in (_Field.REQUEST, _Field.OPERATION, _Field.SLOT_REQUEST, _Field.TAIL) else 8


@dataclass(frozen=True)
class _Pointer:
    role: str
    offset: int = 0


@dataclass(frozen=True)
class _Index:
    """An unsigned integer in [0, maximum] times stride, without overflow."""

    maximum: int
    stride: int = 1
    from_tail: bool = False


type _Value = int | _Kind | _Pointer | _Index | _Field
type _Point = tuple[int, tuple[int, ...]]
type _State = dict[int, tuple[int, _Value]]
type _Table = dict[_Point, _State]
type _Projection = Callable[[_Point, _State], _State]
type Write = Callable[[tuple[int, ...]], None]
type Read = Callable[[int], tuple[int, ...]]

_SCALAR = (int, _Index, _Field)
_REQUEST_FIELDS = {4: _Field.REQUEST, 8: _Field.OPERATION, 24: _Field.EXTENT, 32: _Field.LENGTH}
_SUBMISSION = {_Pointer("slot", 12): _Field.REQUEST, _Pointer("slot", 16): _Field.CHECKED}
_DELIVERY = {_Pointer("request"): _Field.SLOT_REQUEST, _Pointer("length"): _Kind.LENGTH}
_BATCH = "vos_copy_submit_batch"
_SUBMIT = "vos_copy_submit"
_TAKE = "vos_copy_take"
_INIT = "vos_copy_init_generation"
_ARGUMENTS = {
    **activation._CALLS, "vos_copy_init": {10: "ring"}, "vos_copy_prepare_sleep": {10: "ring"},
    _BATCH: {10: "ring", 11: "inputs", 13: "results", 14: "signals"},
    "vos_copy_notify": {10: "send"}, "vos_copy_poll": {10: "pending"},
}
_SCALARS = {_INIT: (11,), _SUBMIT: (11, 12, 13, 15, 16), _TAKE: (12,), _BATCH: (12,),
            "vos_copy_notify": (11, 12), "vos_copy_poll": (11,)}
HEADER_ACCESS = {
    _INIT: {0: ("sb",), 1: ("sb",), 4: ("sw",), 8: ("sw",)},
    _SUBMIT: {0: ("lbu", "sb"), 1: ("lbu",), 4: ("amoswap.w.aqrl",), 8: ("lw",)},
    _TAKE: {0: ("lbu",), 1: ("lbu", "sb")},
    "vos_copy_prepare_sleep": {0: ("lbu",), 1: ("lbu",), 4: ("sw",)},
}
_STRIDE = {"inputs": 40, "results": 4, "signals": 4}


def _public(value: _Value) -> bool:
    return isinstance(value, _SCALAR) or value in (_Kind.PUBLIC, _Kind.LENGTH)


def _check_length(value: _Value, config: Config, use: str) -> None:
    if value not in (_Kind.LENGTH, _Field.CHECKED) and not (isinstance(value, int) and 0 <= value <= config.maximum):
        raise ValueError(f"unbounded {use}")


def _join(left: _State, right: _State) -> _State:
    """Nonnegative keys name registers, negative keys name whole stack stores."""
    common: _State = {}
    for key in left.keys() & right.keys():
        width, a = left[key]
        size, b = right[key]
        if width == size:
            if a == b:
                common[key] = left[key]
            elif _public(a) and _public(b):
                common[key] = width, _Kind.PUBLIC
    return common


def _read(state: _State, key: int, width: int = 8) -> _Value:
    if key not in state or state[key][0] != width:
        raise ValueError(f"missing or incompatible value at {key}")
    return state[key][1]


def _alu(word: Word, args: list[_Value]) -> _Value:
    op = word.op
    if op == "lui":
        return (word.args[1] << 12) % (1 << 64)
    first = args[0]
    imm = word.args[-1]
    if op == "andi" and imm == 255 and first is _Kind.SECRET:
        return first
    if not all(_public(x) for x in args):
        raise ValueError(f"nonpublic or capability operand to {op}")
    if op == "addi":
        if imm == 0:
            return first
        if isinstance(first, int):
            return (first + imm) % (1 << 64)
    if op == "addiw" and first == 0 and imm >= 0:
        return imm
    if op == "andi" and imm >= 0:
        return _Index(imm, from_tail=first is _Field.TAIL)
    if isinstance(first, _Index):
        if op == "srli" and first.stride % (1 << imm) == 0:
            return _Index(first.maximum, first.stride >> imm, first.from_tail)
        if op == "slli":
            factor = 1 << imm
        elif op == "mul" and isinstance(args[1], int) and args[1] > 0:
            factor = args[1]
        else:
            return _Kind.PUBLIC
        if first.maximum * first.stride * factor < 1 << 64:
            return _Index(first.maximum, first.stride * factor, first.from_tail)
    return _Kind.PUBLIC


def _offset(base: _Value, delta: _Value, config: Config, *, taking: bool = False) -> _Pointer:
    if not isinstance(base, _Pointer) or base.role == "parent":
        raise ValueError("address lacks a live argument or frame")
    if isinstance(delta, int) and -(1 << 31) <= delta < 1 << 31:
        return _Pointer(base.role, base.offset + delta)
    if isinstance(delta, _Index):
        if (base == _Pointer("ring", 16) and delta.stride == 24 + config.maximum
                and delta.maximum < config.capacity):
            if taking and (not delta.from_tail or delta.maximum != config.capacity - 1
                           or config.capacity & (config.capacity - 1)):
                raise ValueError("take slot differs from the acquired tail")
            return _Pointer("slot")
        if delta.stride == 1 and delta.maximum < config.maximum:
            if base == _Pointer("slot", 24):
                return _Pointer("staged")
            if base in (_Pointer("payload"), _Pointer("destination")):
                return _Pointer(base.role + "_byte")
    raise ValueError(f"unbounded or nonpublic {base.role} offset")


def _external(entry: str, pointer: _Pointer, op: str) -> _Kind | _Pointer | _Field:
    """Check a [field](../../components/copy-service/include/vos_copy_service.h) under its argument contract."""
    role, offset = pointer.role, pointer.offset
    operation = {_BATCH: _SUBMIT, "vos_copy_init": _INIT}.get(entry, entry)
    if role == "ring":
        valid = op in HEADER_ACCESS.get(operation, {}).get(offset, ())
    elif role == "slot":
        valid = ((offset in (0, 4, 8, 12) and op in ("lw", "sw"))
                 or (offset == 16 and op in ("ld", "sd")))
        if op.startswith("s"):
            valid = valid and offset in {_INIT: (0, 4, 8, 12, 16), _SUBMIT: (0, 8, 12, 16),
                                        _TAKE: (0, 4)}.get(operation, ())
        else:
            valid = valid and operation in (_SUBMIT, _TAKE)
    elif role == "inputs":
        valid = {0: "lwu", 4: "lwu", 8: "lwu", 16: "lc", 24: "ld", 32: "ld"}.get(offset) == op
        if valid and op == "lc":
            return _Pointer("payload")
        if valid and offset in _REQUEST_FIELDS:
            return _REQUEST_FIELDS[offset]
    elif role in ("payload_byte", "staged", "destination_byte"):
        if offset == 0 and (operation, role, op) in (
            (_SUBMIT, "payload_byte", "lbu"), (_SUBMIT, "staged", "sb"),
            (_TAKE, "staged", "lbu"), (_TAKE, "destination_byte", "sb"),
        ):
            return _Kind.SECRET
        valid = False
    else:
        valid = offset == 0 and op == {"length": "sd", "request": "sw", "signal": "sw",
                                       "results": "sw", "signals": "sw", "send": "sd", "pending": "ld"}.get(role)
    if not valid:
        raise ValueError(f"unexpected {op} on {role} field {offset}")
    return _Kind.PUBLIC


def _memory(entry: str, state: _State, word: Word, config: Config, outputs: set[_Pointer]) -> _Value:
    op = word.op
    reg, imm, base = word.args
    atomic = op == "amoswap.w.aqrl"
    width = 4 if atomic else copy_returns._WIDTH[op]
    location = _offset(_read(state, base), 0 if atomic else imm, config)
    store = op.startswith("s") or atomic
    value = _read(state, imm if atomic else reg) if store else _Kind.PUBLIC
    if location.role != "stack":
        expected = _external(entry, location, op)
        if store and not (_public(value) if expected is _Kind.PUBLIC else value is _Kind.SECRET):
            raise ValueError("external store mixes public data, authority or payload")
        if store and entry in (_SUBMIT, _BATCH) and location in _SUBMISSION:
            if location.offset == 16:
                _check_length(value, config, "slot length store")
            if value is not _SUBMISSION[location]:
                raise ValueError("slot length differs from checked request" if location.offset == 16
                                 else "slot request identity differs")
            outputs.add(location)
            return _Kind.PUBLIC
        if entry == _TAKE:
            if location == _Pointer("ring", 1) and op == "lbu":
                return _Field.TAIL
            if store and location in _DELIVERY:
                if value is not _DELIVERY[location]:
                    raise ValueError(f"wrong delivery {location.role} origin")
                outputs.add(location)
            if not store and location == _Pointer("slot", 12):
                return _Field.SLOT_REQUEST
        if location == _Pointer("slot", 16):
            # The slot contract gives the initial bound. Only full-width
            # length accesses are legal here and every writer must preserve it.
            if store:
                _check_length(value, config, "slot length store")
            return _Kind.LENGTH
        return expected

    # The alias check also protects the two reserved parent slots from
    # indirect writes. An overlapping partial store kills a complete spill.
    address = location.offset
    if address % width or address + width > 0 or atomic:
        raise ValueError("invalid frame access")
    if store:
        for key, (size, _) in tuple(state.items()):
            if key < 0 and key < address + width and address < key + size:
                del state[key]
        if op == "sc":
            if base != 2 or not (isinstance(value, _Pointer) or value is _Kind.LINK):
                raise ValueError("invalid capability spill")
        elif not _public(value):
            raise ValueError("nonpublic scalar spill")
        elif not isinstance(value, _Field) or width != value.width:
            value = _Kind.PUBLIC
        state[address] = width, value
    else:
        value = _read(state, address, width)
        if (op == "lc") == _public(value):
            raise ValueError("reload changes spill type")
    return value


def _sp(state: _State) -> int:
    pointer = _read(state, 2)
    if not isinstance(pointer, _Pointer) or pointer.role != "stack":
        raise ValueError("missing live stack")
    return pointer.offset


def _step(entry: str, before: _State, word: Word, config: Config, outputs: set[_Pointer]) -> _State:
    state = before.copy()
    op, args, dest = word.op, word.args, word.dest
    if op == "cjalr":
        if _read(state, 1) is not _Kind.LINK:
            raise ValueError("return lacks its link")
        return state
    if op == "fence":
        return state
    if op == "cjal":
        value: _Value = _Kind.LINK
    elif op in copy_returns._WIDTH or op == "amoswap.w.aqrl":
        value = _memory(entry, state, word, config, outputs)
        if dest == 2:
            if not isinstance(value, _Pointer) or value.role != "parent":
                raise ValueError("invalid parent stack reload")
            top = value.offset
            for key, (_, saved) in tuple(state.items()):
                if key < top or (isinstance(saved, _Pointer) and saved.role == "stack" and saved.offset < top):
                    del state[key]
            value = _Pointer("stack", top)
    elif op == "cmove":
        value = _Pointer("parent", _sp(state)) if args[1] == 2 else _read(state, args[1])
    elif op in ("cincoffset", "cincoffsetimm"):
        delta = args[2] if op == "cincoffsetimm" else _read(state, args[2])
        value = _offset(_read(state, args[1]), delta, config, taking=entry == _TAKE)
    else:
        value = _alu(word, [_read(state, r) for r in word.reads])
    if dest:
        state[dest] = 8, value
    return state


def _indices(costs: Checked, proof: Certificate, plan: Plan,
             config: Config) -> tuple[dict[int, _Index], tal_copy_induction.AffineBound]:
    """Recover the unsigned fallthrough facts for initialization and staging."""
    code = costs.code
    blocks = {block.start: block for block in proof.blocks}
    _, stage, _, init, _, _ = plan.loops
    for loop, temp, limit, maximum in ((init, 14, 31, config.capacity), (stage, 13, 15, config.maximum)):
        h = loop.header
        header = blocks[h]
        latch = blocks[loop.latch]
        bound = ("addiw", (limit, 0, maximum)) if loop == init else ("addi", (limit, 14, 0))
        if (header.end != h + 12 or header.kind != "branch"
                or header.targets != (header.end, latch.end)
                or [(code[p].op, code[p].args) for p in range(h, header.end, 4)] != [
                    ("addi", (temp, 5, 0)), bound, ("bgeu", (temp, limit, latch.end))]):
            raise ValueError("incorrect slot or byte index guard")

    h, latch = stage.header, blocks[stage.latch]
    incoming = {block.start for block in proof.blocks if h in block.targets}
    if (incoming != {h - 4, latch.start} or blocks[h - 4].kind != "next"
            or latch.kind != "jump" or latch.targets != (h,)
            or latch.end - latch.start < 12
            or any(code[p].dest in (1, 5, 14) for p in range(blocks[h].end, latch.end - 12, 4))
            or [(code[p].op, code[p].args) for p in (h - 4, latch.end - 12, latch.end - 8)] != [
                ("addi", (5, 0, 0)), ("addi", (15, 5, 0)), ("addi", (5, 15, 1))]):
        raise ValueError("incorrect staging index induction")
    # Both ADDIs operate at XLEN. The public paths below must establish
    # the length bound in x14 before the index can justify a byte access.
    induction = tal_copy_induction.affine(64, code[h - 4].args[2], code[latch.end - 8].args[2], config.maximum)
    if (induction.last_index is None or stage.visits != induction.header_visits
            or costs.header_visits.get(h) != induction.header_visits):
        raise ValueError("staging visit charge differs from byte induction")
    return {init.header + 8: _Index(config.capacity - 1), h + 8: _Index(induction.last_index)}, induction


def _limit_result(code: dict[int, Word], proof: Certificate, start: int, maximum: int) -> None:
    """On all forward paths the last assignment to the helper result must be a bounded literal."""
    incoming = {start: False}
    returned = False
    for block in proof.blocks:
        if block.start not in incoming:
            continue
        bounded = incoming[block.start]
        for pc in range(block.start, block.end, 4):
            word = code[pc]
            if word.dest == 10:
                op, args = word.op, word.args
                bounded = ((op == "lui" and 0 <= args[1] << 12 <= maximum)
                           or (op in ("addi", "addiw") and args[1] == 0 and 0 <= args[2] <= maximum))
        if block.kind == "return":
            if not bounded:
                raise ValueError("unbounded copy limit result")
            returned = True
        elif block.kind not in ("branch", "jump", "next") or any(t <= block.start for t in block.targets):
            raise ValueError("unsupported copy limit helper")
        for target in block.targets:
            incoming[target] = bounded and incoming.get(target, True)
    if not returned:
        raise ValueError("copy limit helper has no return")


def _selector(code: dict[int, Word], start: int, config: Config) -> None:
    """Check the [operation selector](copy_service.py#configuration_header) over a complete input partition.

    None represents every selector outside the declaration. Only moves
    and equality tests against declared indices or the same symbol can
    consume that value. The frame checks cover the spills and return.
    """
    declared = range(len(config.payloads))
    budget = 65536
    for case in range(len(declared) + 1):
        registers: dict[int, int | None] = {0: 0, 10: case if case in declared else None}
        expected = config.payloads[case] if case in declared else 0
        pc = start
        while True:
            budget -= 1
            if budget < 0:
                raise ValueError("copy selector analysis budget exceeded")
            word = code[pc]
            op, args, dest = word.op, word.args, word.dest
            successor = pc + 4
            if op == "cjalr":
                if registers.get(10) != expected:
                    raise ValueError(f"{pc:#x}: copy selector result differs for case {case}")
                break
            if op in ("beq", "bne"):
                if args[0] not in registers or args[1] not in registers:
                    raise ValueError("unknown copy selector comparison")
                a, b = registers[args[0]], registers[args[1]]
                if ((a is None and b is not None and b not in declared)
                        or (b is None and a is not None and a not in declared)):
                    raise ValueError("comparison splits the unknown selector class")
                if (a == b) == (op == "beq"):
                    successor = args[-1]
            elif op == "cjal" and dest == 0:
                successor = args[-1]
            elif op in ("sc", "cmove", "cincoffsetimm", "lc"):
                if dest:
                    registers.pop(dest, None)
            elif op == "addi" and args[2] == 0 and args[1] in registers and dest:
                registers[dest] = registers[args[1]]
            elif op in ("addiw", "addi") and args[1] == 0 and dest:
                registers[dest] = args[2] % (1 << 64)
            elif op == "lui" and dest:
                registers[dest] = (args[1] << 12) % (1 << 64)
            else:
                raise ValueError(f"{pc:#x}: unsupported copy selector instruction")
            pc = successor


@dataclass(frozen=True)
class _Guard:
    accepted: int
    operation_edges: tuple[int, int]
    inputs: dict[int, dict[int, _Field]]
    staging_entry: int
    take_comparison: int
    take_accepted: int


def _take_guard(code: dict[int, Word], proof: Certificate) -> tuple[int, int]:
    """Find the [take guard](../../docs/implementation/contracts/production-admission.md#the-acquired-take-slot-and-its-capacity-guard).

    A zero at the branch can only come from the unsigned comparison.
    The argument walk checks its operands and marks the exact saved
    capacity on this edge. No intervening instruction can change it.
    """
    blocks = {b.start: b for b in proof.blocks}
    entries = dict(proof.entries)
    if any(entries[_TAKE] in b.targets for b in proof.blocks):
        raise ValueError("take adapter has a second entry edge")
    guards = []
    for compared in proof.blocks:
        if (compared.kind != "jump" or compared.end - compared.start < 8
                or code[compared.end - 8].op != "sltu"):
            continue
        merge = blocks[compared.targets[0]]
        if merge.kind != "branch" or tal_copy_induction._body(merge, code) != (
                ("addi", (12, 14, 0)), ("beq", (12, 0, merge.targets[1]))):
            continue
        incoming = [b for b in proof.blocks if merge.start in b.targets and b != compared]
        if (len(incoming) != 1 or merge.start in entries.values()
                or tal_copy_induction._body(incoming[0], code) != (("addiw", (14, 0, 1)),)
                or code[compared.end - 8].args != (14, 15, 13)
                or merge.targets[0] == merge.targets[1]):
            raise ValueError("invalid take capacity guard")
        guards.append((compared.end - 8, merge.end - 4))
    if len(guards) != 1:
        raise ValueError("expected one take capacity guard")
    return guards[0]


def _length_guard(code: dict[int, Word], proof: Certificate, plan: Plan, config: Config) -> _Guard:
    """Recognize the [submit length test](../../docs/implementation/contracts/production-admission.md#length-bounds-in-the-installed-copy-service)."""
    blocks = {block.start: block for block in proof.blocks}
    external = set(dict(proof.entries).values())

    def sources(pc: int, count: int) -> list[int]:
        incoming = [b.start for b in proof.blocks if pc in b.targets]
        if pc in external or len(incoming) != count:
            raise ValueError("bypassed copy length guard")
        return incoming

    scan = plan.loops[4]
    initial, = (pc for pc in sources(scan.header, 2) if pc != scan.latch)
    gate, = sources(initial, 1)
    compared, rejected = sources(gate, 2)
    call, = sources(compared, 1)
    g = blocks[gate]
    helper = blocks[call]
    if (g.kind != "branch" or g.end == initial or helper.kind != "call" or helper.end != compared
            or tal_copy_induction._body(helper, code) != (
                ("lw", (12, 16, 2)), ("addi", (10, 12, 0)), ("cjal", (1, helper.targets[0])))
            or tal_copy_induction._body(g, code) != (("addi", (12, 12, 0)), ("beq", (12, 0, initial)))
            or tal_copy_induction._body(blocks[rejected], code) != (("addiw", (12, 0, 1)),)
            or tal_copy_induction._body(blocks[compared], code) != (
                ("ld", (11, 32, 2)), ("addi", (13, 11, 0)), ("addi", (12, 10, 0)),
                ("slli", (12, 12, 32)), ("srli", (12, 12, 32)),
                ("sltu", (12, 12, 13)), ("cjal", (0, gate)))):
        raise ValueError("invalid copy length guard")
    _limit_result(code, proof, helper.targets[0], config.maximum)
    _selector(code, helper.targets[0], config)

    # Both short-circuit joins receive either the comparison or a
    # constant one. Only a zero can reach the next test.
    def predecessor(success: int, failure: int, decision: int, flag: int) -> tuple[int, int, int]:
        merge, = sources(success, 1)
        tested, fail = sources(merge, 2)
        if (blocks[merge].targets != (success, failure)
                or tal_copy_induction._body(blocks[merge], code) != (
                    ("addi", (decision, flag, 0)), ("bne", (decision, 0, failure)))
                or tal_copy_induction._body(blocks[fail], code) != (("addiw", (flag, 0, 1)),)):
            raise ValueError("bypassed copy request guard")
        return tested, merge, fail

    extent, extent_join, extent_fail = predecessor(call, rejected, 10, 10)
    operation, op_join, op_fail = predecessor(extent, extent_fail, 15, 14)
    if (tal_copy_induction._body(blocks[operation], code) != (
            ("lw", (10, 16, 2)), ("addi", (13, 10, 0)), ("addiw", (31, 0, len(config.payloads))),
            ("sltu", (14, 13, 31)), ("xori", (14, 14, 1)), ("cjal", (0, op_join)))
            or tal_copy_induction._body(blocks[extent], code) != (
                ("ld", (11, 32, 2)), ("addi", (14, 11, 0)), ("ld", (13, 56, 2)),
                ("addi", (15, 13, 0)), ("sltu", (10, 15, 14)), ("cjal", (0, extent_join)))):
        raise ValueError("incorrect copy request guard")
    stage = plan.loops[1].header
    routines = {b.targets[0] for b in proof.blocks if b.kind == "call" and b.targets[0] < stage}
    if not routines:
        raise ValueError("missing staging routine")
    return _Guard(g.end - 4, (operation, op_fail), {
        operation: {16: _Field.OPERATION},
        extent: {32: _Field.LENGTH, 56: _Field.EXTENT},
        call: {16: _Field.OPERATION},
        compared: {32: _Field.LENGTH},
    }, max(routines), *_take_guard(code, proof))


def _guarded_length(state: _State) -> _State:
    # The rejected arm makes the branch false. On the other arm the
    # exact saved word passed the unsigned test on the taken edge.
    slot = _sp(state) + 32
    if _read(state, slot) is not _Field.LENGTH:
        raise ValueError("missing original copy length")
    return {**state, slot: (8, _Field.CHECKED)}


def _guarded_capacity(state: _State) -> _State:
    saved = _sp(state) + 32
    if _read(state, saved) is not _Field.CAPACITY:
        raise ValueError("wrong saved take capacity")
    return {**state, saved: (8, _Field.CHECKED_CAPACITY)}


def _advance(state: _State) -> _State:
    """At the batch latch only the three updated private cursors can start the next item."""
    renewed = {key: cell for key, cell in state.items()
               if not isinstance(cell[1], _Field)
               and not (isinstance(cell[1], _Pointer)
                        and (cell[1].role in _STRIDE or cell[1].role in ("payload", "payload_byte")))}
    for offset, role in ((24, "inputs"), (40, "results"), (48, "signals")):
        location = _sp(state) + offset
        if _read(state, location) != _Pointer(role, _STRIDE[role]):
            raise ValueError(f"wrong batch stride or origin for {role}")
        renewed[location] = 8, _Pointer(role)
    return renewed


def _check_stage_arguments(entry: str, state: _State, config: Config) -> None:
    destination, capacity, source, extent, length = (_read(state, r) for r in range(10, 15))
    _check_length(length, config, "staging length")
    payload = _Pointer("slot", 24)
    if entry in (_SUBMIT, _BATCH):
        if (destination, capacity, source) != (payload, config.maximum, _Pointer("payload")):
            raise ValueError("wrong staging buffers or capacity")
        if extent is not _Field.EXTENT:
            raise ValueError("staging extent differs from request")
        if length is not _Field.CHECKED:
            raise ValueError("staging length differs from checked request")
    elif (entry != _TAKE or (destination, capacity, source) != (
            _Pointer("destination"), _Field.CHECKED_CAPACITY, payload)
          or length is not _Kind.LENGTH or extent is not _Kind.LENGTH):
        raise ValueError("wrong delivery staging arguments")


def _check_result(state: _State) -> None:
    if _sp(state) or not _public(_read(state, 10)):
        raise ValueError("invalid public return")


def _covers(source: _State, target: _State) -> bool:
    for key, (size, claim) in target.items():
        if key not in source:
            return False
        width, available = source[key]
        if width != size or (claim != available and not (claim is _Kind.PUBLIC and _public(available))):
            return False
    return True


def _changes(source: _State, target: _State) -> tuple[int, ...]:
    """Describe a weaker entry by differences from its first incoming edge."""
    if not _covers(source, target):
        raise ValueError("inconsistent inferred argument state")
    return tuple(sorted(2 * (key if key >= 0 else 31 - key) + int(key in target)
                        for key, value in source.items() if target.get(key) != value))


def _project(source: _State, changes: tuple[int, ...]) -> _State:
    state = source.copy()
    last = -1
    for change in changes:
        index, widen = divmod(change, 2)
        key = index if index < 32 else 31 - index
        if index <= last or key not in source:
            raise ValueError("unknown or unordered argument location")
        last = index
        if widen:
            width, value = source[key]
            if not isinstance(value, _SCALAR) and value is not _Kind.LENGTH:
                raise ValueError("invalid argument widening")
            state[key] = width, _Kind.PUBLIC
        else:
            del state[key]
    return state


def _entry(name: str, start: int, code: dict[int, Word], config: Config,
           guards: dict[int, _Index], batch_edge: tuple[int, int], ends: dict[int, int],
           stage: int, guard: _Guard, project: _Projection | None) -> tuple[_Table, dict[str, int | str]]:
    entry = _INIT if name == "_start" else name
    initial: _State = {0: (8, 0), 1: (8, _Kind.LINK), 2: (8, _Pointer("stack"))}
    for reg, role in _ARGUMENTS[entry].items():
        initial[reg] = 8, _Pointer(role)
    for reg in _SCALARS.get(entry, ()):
        initial[reg] = 8, _Kind.PUBLIC
    if entry == _SUBMIT:
        for reg, offset in ((12, 4), (13, 8), (15, 24), (16, 32)):
            initial[reg] = 8, _REQUEST_FIELDS[offset]
    if entry == _TAKE:
        initial[12] = 8, _Field.CAPACITY
    outputs: set[_Pointer] = set()
    tail_samples: set[int] = set()
    reached: _Table = {}
    pending: deque[_Point] = deque()
    edges = 0

    def send(source: int, pc: int, calls: tuple[int, ...], state: _State) -> None:
        nonlocal edges
        edges += 1
        key = (pc, calls)
        previous = reached.get(key)
        if project is not None:
            if previous is None:
                reached[key] = project(key, state)
                pending.append(key)
            if not _covers(state, reached[key]):
                raise ValueError(f"{source:#x} -> {pc:#x}: unjustified argument state")
            return
        merged = state if previous is None else _join(previous, state)
        if previous != merged:
            reached[key] = merged
            pending.append(key)

    def transfer(pc: int, end: int, calls: tuple[int, ...]) -> _State:
        """Check the inputs and effects of one block before following either successor."""
        state = reached[pc, calls]
        for offset, field in guard.inputs.get(pc, {}).items():
            if _read(state, _sp(state) + offset, field.width) is not field:
                raise ValueError(f"wrong original request {field.name.lower()}")
        if pc == stage:
            if not calls or code[calls[-1]].args[1] != guard.staging_entry:
                raise ValueError("staging loop lacks its checked call")
            _check_length(_read(state, 14), config, "staging length")
        if pc == guard.staging_entry:
            _check_stage_arguments(entry, state, config)
        for site in range(pc, end, 4):
            if site == guard.take_comparison and (
                    entry != _TAKE or _read(state, 15) is not _Field.CAPACITY
                    or _read(state, 13) is not _Kind.LENGTH):
                raise ValueError("wrong take capacity comparison operands")
            instruction = code[site]
            state = _step(entry, state, instruction, config, outputs)
            if (entry == _TAKE and instruction.op == "lbu" and instruction.dest
                    and _read(state, instruction.dest) is _Field.TAIL):
                tail_samples.add(site)
                if pc != start or len(tail_samples) != 1:
                    raise ValueError("take needs one initial tail sample")
        return state

    send(start, start, (), initial)
    returns = set()
    steps = 0
    while pending:
        pc, calls = pending.popleft()
        end = ends[pc]
        steps += (end - pc) // 4
        if steps > 65536 or len(calls) > 32 or code[pc].op == "ebreak":
            raise ValueError(f"{entry}: unsupported path or argument analysis budget")
        try:
            state = transfer(pc, end, calls)
            pc = end - 4
            word = code[pc]
            if word.op == "cjalr":
                if calls:
                    send(pc, calls[-1] + 4, calls[:-1], state)
                else:
                    _check_result(state)
                    returns.add(pc)
            elif word.op == "cjal":
                target = word.args[1]
                if (pc, target) == batch_edge:
                    state = _advance(state)
                send(pc, target, (*calls, pc) if word.dest else calls, state)
            else:
                if word.op in copy_returns._BRANCH:
                    taken = _guarded_length(state) if pc == guard.accepted else state
                    if pc == guard.take_accepted:
                        taken = _guarded_capacity(state)
                    send(pc, word.args[-1], calls, taken)
                    if pc in guards:
                        state = {**state, 5: (8, guards[pc])}
                send(pc, pc + 4, calls, state)
        except ValueError as exc:
            raise ValueError(f"{name} at {pc:#x}: {exc}") from exc
    if not returns:
        raise ValueError(f"{name}: missing public return")
    if entry in (_SUBMIT, _BATCH) and outputs != _SUBMISSION.keys():
        raise ValueError(f"{name}: missing request or length store")
    if entry == _TAKE and outputs != _DELIVERY.keys():
        raise ValueError(f"{name}: missing delivery metadata store")
    stage_contexts = sum(pc == stage for pc, _ in reached)
    if bool(stage_contexts) != (entry in (_BATCH, _SUBMIT, _TAKE)):
        raise ValueError(f"{name}: unexpected staging coverage")
    base = min(code)
    sites = sorted({site for pc, _ in reached for site in range(pc, ends[pc], 4)})
    return reached, {
        "sites": len(sites), "contexts": steps, "returns": len(returns),
        "blocks": len(reached), "edges": edges - 1, "bounded_staging_contexts": stage_contexts,
        "branches": sum(code[pc].op in copy_returns._BRANCH for pc in sites),
        "relative_sites_sha256": digest_bytes(b"".join((pc - base).to_bytes(4, "little") for pc in sites)),
    }


def check(costs: Checked, proof: Certificate, plan: Plan, config: Config, *,
          write: Write | None = None, read: Read | None = None
          ) -> tuple[dict[str, dict[str, int | str]], tal_copy_induction.AffineBound]:
    """Consume the same decoded words and validated loop plan as the cost reader."""
    code = costs.code
    entries = dict(proof.entries)
    if (set(entries) - {"_start"} != set(copy_envelope.PUBLIC_ENTRIES)
            or len(set(entries.values())) != len(entries) or len(plan.loops) != 6):
        raise ValueError("argument analysis requires the complete copy exports and loops")
    guards, induction = _indices(costs, proof, plan, config)
    length_guard = _length_guard(code, proof, plan, config)
    batch = plan.loops[-1]
    ends = {block.start: block.end for block in proof.blocks}
    edge = ends[batch.latch] - 4, batch.header
    if read is not None and write is not None:
        raise ValueError("choose argument replay or emission")

    def verify(key: str, pc: int) -> dict[str, int | str]:
        def walk(project: _Projection | None) -> tuple[_Table, dict[str, int | str]]:
            return _entry(key, pc, code, config, guards, edge, ends, plan.loops[1].header, length_guard, project)

        def claim(point: _Point, state: _State) -> _State:
            if read is not None:
                changes = read(len(state))
            else:
                changes = _changes(state, facts[point])
                if write is not None:
                    write(changes)
            return _project(state, changes)

        facts = walk(None)[0] if read is None else {}
        return walk(claim)[1]

    reports = {key: verify(key, pc) for key, pc in sorted(entries.items())}
    tal_copy_induction.check_staging(code, proof, plan.loops[1], length_guard.staging_entry)
    tal_copy_window.check(code, proof, plan.loops[3], plan.loops[4], batch, config,
                          length_guard.operation_edges, length_guard.accepted)
    return reports, induction
