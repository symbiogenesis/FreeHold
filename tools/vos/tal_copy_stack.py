# SPDX-License-Identifier: Apache-2.0
"""Follow [copy stack arguments](../admission/README.md#copy-stack-arguments) across direct calls.

Addresses are relative to the top of the exported stack. External capabilities,
including those loaded through external parameters, must exclude that stack.
"""

from collections import deque
from dataclasses import dataclass

from vos import copy_returns
from vos.tal_copy_decode import Word


@dataclass(frozen=True)
class _Pointer:
    address: int
    low: int
    high: int


# A saved SP, retired borrow, or incompatible join may never be dereferenced.
_UNKNOWN = _Pointer(0, 0, 0)
type _Value = int | _Pointer | None
type _Point = tuple[int, tuple[int, ...]]


@dataclass(frozen=True)
class _State:
    initialized: frozenset[int]
    # Nonnegative keys are registers. Negative keys are aligned stack cells.
    values: dict[int, _Value]


def _meet(a: _State, b: _State) -> _State:
    combined: dict[int, _Value] = {}
    for key in a.values.keys() | b.values.keys():
        left, right = a.values.get(key), b.values.get(key)
        if left == right:
            combined[key] = left
        elif isinstance(left, _Pointer) or isinstance(right, _Pointer):
            combined[key] = _UNKNOWN
    return _State(a.initialized & b.initialized, combined)


def _step(pc: int, word: Word, state: _State, top: int, frame: int, indirect: set[int]) -> _State:
    op, args = word.op, word.args
    bottom = top - frame
    initialized = state.initialized
    values = state.values.copy()
    result: _Value = None
    if op in copy_returns._WIDTH:
        reg, offset, base = args
        width = copy_returns._WIDTH[op]
        pointer = values.get(base)
        address: int | None = None
        if base == 2:
            # The direct return analysis checks the two saved slots and the
            # bounds and alignment of all other direct frame accesses.
            address = bottom + offset
        elif isinstance(pointer, _Pointer):
            address = pointer.address + offset
            if address % width or address < pointer.low or address + width > pointer.high:
                raise ValueError(f"{pc:#x}: unresolved or out-of-frame stack alias")
            indirect.add(pc)
        saved = values.get(reg) if op == "sc" else None
        if isinstance(saved, _Pointer) and base != 2:
            raise ValueError(f"{pc:#x}: stack authority leaves its private frame")
        if address is not None:
            span = range(address, address + width)
            cell = address & ~7
            if op.startswith("s"):
                initialized = initialized.union(span)
                # Any partial scalar write clears the whole capability tag.
                values.pop(cell, None)
                if isinstance(saved, _Pointer):
                    values[cell] = saved
            else:
                if not initialized.issuperset(span):
                    raise ValueError(f"{pc:#x}: uninitialized stack load at {address} of {width} bytes")
                if op == "lc":
                    result = values.get(cell)
        if op == "lc" and reg == 2:
            initialized = frozenset(byte for byte in initialized if byte >= top)
            for key, value in tuple(values.items()):
                if key < top:
                    del values[key]
                elif isinstance(value, _Pointer) and value.high == top:
                    values[key] = _UNKNOWN
    elif op == "cmove":
        result = _UNKNOWN if args[1] == 2 else values.get(args[1])
    elif op in ("cincoffset", "cincoffsetimm") and word.dest != 2:
        source = values.get(args[1])
        if args[1] == 2:
            source = _Pointer(bottom, bottom + 16, top)
        if isinstance(source, _Pointer):
            delta = args[2] if op == "cincoffsetimm" else values.get(args[2])
            if not isinstance(delta, int) or not source.low <= source.address + delta < source.high:
                raise ValueError(f"{pc:#x}: unresolved or out-of-frame stack derivation")
            result = _Pointer(source.address + delta, source.low, source.high)
    elif op in ("addi", "addiw") and args[1] == 0:
        result = args[2]
    elif op == "amoswap.w.aqrl" and isinstance(values.get(args[2]), _Pointer):
        raise ValueError(f"{pc:#x}: stack atomic outside copy convention")
    if word.dest not in (0, 2):
        if result is None:
            values.pop(word.dest, None)
        else:
            values[word.dest] = result
    return _State(initialized, values)


@dataclass(frozen=True)
class Coverage:
    sites: int
    contexts: int
    indirect_sites: int
    stack_bytes: int


def check(code: dict[int, Word], entries: dict[str, int], stack_bytes: int, *,
          protected: dict[int, frozenset[int]] | None = None) -> Coverage:
    """Use the direct return trial's callee order and frame discipline before tracking aliases."""
    body = {pc: (word.op, word.args) for pc, word in code.items() if word.op != "ebreak"}
    exports = entries.copy()
    # A roster prefix jumps directly to an already exported routine. Its
    # placement before the callee-first body is independent of call order.
    if (start := exports.get("_start")) is not None and len(exports) > 1:
        exports.pop("_start")
        jump = body.pop(start, None)
        if (start != min(code) or jump is None or jump[0] != "cjal" or jump[1][0] != 0
                or jump[1][1] not in exports.values()):
            raise ValueError("unexpected copy entry prefix")
    analysis = copy_returns._analyze(body, exports, stack_bytes,
                                     registers={pc: (*w.reads, w.dest) for pc, w in code.items()})
    reached: dict[_Point, _State] = {}
    pending: deque[_Point] = deque()
    indirect: set[int] = set()

    def send(point: _Point, incoming: _State) -> None:
        previous = reached.get(point)
        joined = incoming if previous is None else _meet(previous, incoming)
        if previous != joined:
            reached[point] = joined
            pending.append(point)

    for entry in set(exports.values()) | set(analysis.private_roots):
        send((entry, ()), _State(frozenset(), {0: 0}))
    peak = 0
    while pending:
        pc, calls = pending.popleft()
        word = code[pc]
        top = -sum(analysis.states[caller].frame for caller in calls)
        frame = analysis.states[pc].frame
        peak = max(peak, frame - top)
        state = reached[pc, calls]
        after = _step(pc, word, state, top, frame, indirect)
        # An indirect store may reach a live counter through a borrowed
        # parent pointer, even several calls below the loop header.
        if protected is not None and word.op in ("sc", "sd", "sw", "sb") and word.args[2] != 2:
            pointer = state.values.get(word.args[2])
            if isinstance(pointer, _Pointer):
                address = pointer.address + word.args[1]
                bottom = 0
                for active in (*calls, pc):
                    bottom -= analysis.states[active].frame
                    if active in protected and not protected[active].isdisjoint(
                            range(address - bottom, address - bottom + copy_returns._WIDTH[word.op])):
                        raise ValueError(f"{pc:#x}: indirect write to private loop state")
        if word.op == "cjal" and word.dest == 1:
            send((word.args[1], (*calls, pc)), after)
        elif word.op == "cjalr":
            if calls:
                send((calls[-1] + 4, calls[:-1]), after)
        else:
            for successor in copy_returns._successors(pc, body[pc]):
                send((successor, calls), after)

    if {pc for pc, _ in reached} != body.keys() or peak > stack_bytes:
        raise ValueError("incomplete copy stack coverage or insufficient grant")
    return Coverage(len(body), len(reached), len(indirect), peak)
