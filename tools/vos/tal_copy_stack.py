# SPDX-License-Identifier: Apache-2.0
"""Follow [copy stack arguments](../admission/README.md#copy-stack-arguments) across direct calls.

Addresses are relative to the top of the exported stack. External capabilities,
including those loaded through external parameters, must exclude that stack.
"""

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from vos import copy_returns
from vos.tal_copy_certificate import Block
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
type Write = Callable[[tuple[int, ...]], None]
type Read = Callable[[int], tuple[int, ...]]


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


def _covers(source: _State, target: _State) -> bool:
    """Losing an integer is safe. Losing a possible stack origin would permit an unchecked access."""
    return (source.initialized >= target.initialized
            and all(claim == _UNKNOWN or source.values.get(k) == claim for k, claim in target.values.items())
            and all(k in target.values for k, v in source.values.items() if isinstance(v, _Pointer)))


def _changes(source: _State, target: _State) -> tuple[int, ...]:
    """Encode [weaker stack facts](../../docs/implementation/contracts/production-admission.md#detached-stack-argument-states)."""
    if not _covers(source, target):
        raise ValueError("inconsistent inferred stack state")
    result = [4 * (31 - byte) for byte in source.initialized - target.initialized]
    for k in source.values.keys() | target.values.keys():
        if source.values.get(k) != target.values.get(k):
            index = k if k >= 0 else 31 - k
            result.append(4 * index + (2 if k in target.values else 1))
    return tuple(sorted(result))


def _project(source: _State, bottom: int, changes: tuple[int, ...]) -> _State:
    initialized = set(source.initialized)
    values = source.values.copy()
    previous = -1
    for change in changes:
        index, action = divmod(change, 4)
        k = index if index < 32 else 31 - index
        if (change <= previous or (action == 2 and previous == change - 1)
                or index < 3 or k < bottom or action == 3
                or (action and k < 0 and k % 8)):
            raise ValueError("invalid or unordered stack change")
        previous = change
        if action == 0:
            if k not in initialized:
                raise ValueError("unknown initialized stack byte")
            initialized.remove(k)
        elif action == 1:
            if not isinstance(values.get(k), int):
                raise ValueError("only an integer can be dropped from stack facts")
            del values[k]
        else:
            # Another predecessor may carry a pointer even if the first one
            # did not. Such a join must forbid both dereference and escape.
            if values.get(k) == _UNKNOWN:
                raise ValueError("redundant unknown stack alias")
            values[k] = _UNKNOWN
    return _State(frozenset(initialized), values)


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
    blocks: int
    edges: int


def check(code: dict[int, Word], entries: dict[str, int], stack_bytes: int, *,
          protected: dict[int, frozenset[int]] | None = None, blocks: tuple[Block, ...] = (),
          write: Write | None = None, read: Read | None = None) -> Coverage:
    """Use the direct return trial's callee order and frame discipline before tracking aliases."""
    if write is not None and read is not None:
        raise ValueError("choose stack replay or emission")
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
    # Cost checking supplies verified blocks. The standalone stack analysis
    # uses the same traversal with one word per block.
    ends = {b.start: b.end for b in blocks} if blocks else {pc: pc + 4 for pc in body}
    facts: dict[_Point, _State] | None = None
    if read is None:
        facts, coverage = _walk(code, exports, analysis, ends, protected, stack_bytes, None)
        if write is None:
            return coverage

    def claim(point: _Point, state: _State, bottom: int) -> _State:
        if read is not None:
            changes = read(len(state.initialized) + 29 + (-bottom // 8))
        elif facts is not None and write is not None:
            changes = _changes(state, facts[point])
            write(changes)
        else:
            raise ValueError("missing stack projection")
        return _project(state, bottom, changes)

    return _walk(code, exports, analysis, ends, protected, stack_bytes, claim)[1]


def _walk(code: dict[int, Word], exports: dict[str, int], analysis: copy_returns._Analysis,
          ends: dict[int, int], protected: dict[int, frozenset[int]] | None, stack_bytes: int,
          project: Callable[[_Point, _State, int], _State] | None) -> tuple[dict[_Point, _State], Coverage]:
    reached: dict[_Point, _State] = {}
    pending: deque[_Point] = deque()
    indirect: set[int] = set()
    steps = 0

    def send(source: int, point: _Point, incoming: _State) -> None:
        previous = reached.get(point)
        if project is not None:
            pc, calls = point
            if previous is None:
                bottom = -sum(analysis.states[site].frame for site in (*calls, pc))
                reached[point] = project(point, incoming, bottom)
                pending.append(point)
            if not _covers(incoming, reached[point]):
                raise ValueError(f"{source:#x} -> {pc:#x}: unjustified stack state")
            return
        joined = incoming if previous is None else _meet(previous, incoming)
        if previous != joined:
            reached[point] = joined
            pending.append(point)

    roots = set(exports.values()) | set(analysis.private_roots)
    for entry in sorted(roots):
        send(entry, (entry, ()), _State(frozenset(), {0: 0}))
    peak = 0
    while pending:
        start, calls = pending.popleft()
        end = ends[start]
        steps += (end - start) // 4
        if steps > 65536 or len(calls) > 32:
            raise ValueError("copy stack analysis budget exceeded")
        top = -sum(analysis.states[caller].frame for caller in calls)
        after = reached[start, calls]
        for pc in range(start, end, 4):
            word = code[pc]
            frame = analysis.states[pc].frame
            peak = max(peak, frame - top)
            state = after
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
        pc = end - 4
        word = code[pc]
        if word.op == "cjal" and word.dest == 1:
            send(pc, (word.args[1], (*calls, pc)), after)
        elif word.op == "cjalr":
            if calls:
                send(pc, (calls[-1] + 4, calls[:-1]), after)
        else:
            for successor in copy_returns._successors(pc, analysis.sites[pc]):
                send(pc, (successor, calls), after)

    sites = {site for pc, _ in reached for site in range(pc, ends[pc], 4)}
    if sites != analysis.sites.keys() or peak > stack_bytes:
        raise ValueError("incomplete copy stack coverage or insufficient grant")
    contexts = sum((ends[pc] - pc) // 4 for pc, _ in reached)
    # Count each checked transfer once even when inference reprocessed a block.
    edges = 0
    for start, calls in reached:
        last = ends[start] - 4
        edges += (int(bool(calls)) if code[last].op == "cjalr"
                  else len(copy_returns._successors(last, analysis.sites[last])))
    return reached, Coverage(len(sites), contexts, len(indirect), peak, len(reached), edges)
