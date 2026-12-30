# SPDX-License-Identifier: Apache-2.0
"""Check the [copy loop trial](../admission/README.md#copy-loop-and-frame-costs).

The producer orders dependencies. The reader validates that order against the
decoded blocks, charging a single instruction per word. Staging retains a
source obligation. No result here establishes cycle latency or termination.
"""

from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from typing import TYPE_CHECKING, Final

from vos import copy_returns, tal_copy_induction, tal_copy_stack
from vos.tal_copy_certificate import Block, Certificate, verify

if TYPE_CHECKING:
    from collections.abc import Mapping

    from vos.copy_service import Config
    from vos.tal_copy_decode import Word

_MAX: Final = (1 << 64) - 1
_DEPTH: Final = 8


@dataclass(frozen=True)
class Loop:
    header: int
    latch: int
    visits: int


@dataclass(frozen=True)
class Plan:
    loops: tuple[Loop, ...]
    order: tuple[int, ...]


@dataclass(frozen=True)
class Cost:
    instructions: int
    stack_bytes: int


@dataclass(frozen=True)
class Checked:
    bounds: dict[int, Cost]
    header_visits: dict[int, int]
    code: dict[int, Word]
    aliases: tal_copy_stack.Coverage | None


def premises(config: Config) -> dict[str, int]:
    """Header visits in back-edge order. Zero requests an inferred bound."""
    return {
        "vos_copy_batch": 0,
        "vos_copy_stage": config.maximum + 1,
        "vos_copy_activation": 0,
        "vos_copy_init_generation_slots": 0,
        "vos_copy_submit_snapshot": 0,
        "vos_copy_submit_batch": 0,
    }


def _flow(block: Block) -> tuple[int, ...]:
    return block.targets[1:] if block.kind == "call" else block.targets


def propose(proof: Certificate, visits: tuple[int, ...]) -> Plan:
    """Declare the single-latch intervals and a callee- and successor-first order."""
    dependencies: dict[int, tuple[int, ...]] = {}
    edges = []
    for block in proof.blocks:
        if block.kind == "guard":
            continue
        back = [pc for pc in _flow(block) if pc <= block.start]
        edges.extend((pc, block.start) for pc in back)
        dependencies[block.start] = tuple(pc for pc in block.targets if pc not in back)
    if len(edges) != len(visits):
        raise ValueError("copy loop premise population differs")
    loops = tuple(Loop(start, end, n) for (start, end), n in zip(edges, visits, strict=True))
    try:
        return Plan(loops, tuple(TopologicalSorter(dependencies).static_order()))
    except CycleError as exc:
        raise ValueError("recursive call or residual cycle in copy body") from exc


def _structure(blocks: dict[int, Block], roots: set[int], plan: Plan,
               visits: tuple[int, ...]) -> tuple[dict[int, Loop], dict[int, tuple[int, ...]]]:
    """The interval order of executable blocks fixes the parent of each loop."""
    headers: dict[int, Loop] = {}
    previous = -1
    if len(plan.loops) != len(visits):
        raise ValueError("copy loop count differs")
    for loop, bound in zip(plan.loops, visits, strict=True):
        h, last = loop.header, loop.latch
        if (type(h) is not int or type(last) is not int or type(loop.visits) is not int
                or loop.visits != bound or not 0 <= loop.visits <= _MAX
                or h not in blocks or last not in blocks or h > last or last <= previous
                or h in headers or h not in _flow(blocks[last])):
            raise ValueError("invalid loop interval, back edge or trip obligation")
        headers[h] = loop
        previous = last

    active: list[Loop] = []
    scopes: dict[int, tuple[int, ...]] = {}
    for start in blocks:
        if start in headers:
            loop = headers[start]
            if len(active) >= _DEPTH or (active and loop.latch >= active[-1].latch):
                raise ValueError(f"{start:#x}: crossing loops or excessive depth")
            active.append(loop)
        scopes[start] = tuple(item.header for item in active)
        if active and active[-1].latch == start:
            active.pop()
    for root in roots:
        if scopes[root] and scopes[root] != (root,):
            raise ValueError(f"{root:#x}: entry bypasses loop header")
    for pc, block in blocks.items():
        if block.kind == "call":
            target = block.targets[0]
            if target not in roots or scopes[target]:
                raise ValueError(f"{pc:#x}: expected a routine outside all loops")
        for dest in _flow(block):
            source, target_scope = scopes[pc], scopes[dest]
            if dest <= pc:
                if not source or source[-1] != dest or headers[dest].latch != pc:
                    raise ValueError(f"{pc:#x}: undeclared loop back edge")
            elif source != target_scope and target_scope != (*source, dest) and source[:-1] != target_scope:
                raise ValueError(f"{pc:#x}: loop header bypass or unsupported exit")
    return headers, scopes


def _counted(loop: Loop, code: dict[int, Word], blocks: dict[int, Block],
             predecessors: set[int], roots: set[int]) -> int | None:
    """Recognize a zero-based register counter with one immediate unsigned exit test."""
    h, last = loop.header, loop.latch
    head, body = blocks[h], blocks[last]
    if (head.end != h + 12 or last != head.end or body.end < last + 12
            or head.kind != "branch" or head.targets != (last, body.end)
            or body.kind != "jump" or h in roots or len(predecessors) != 2):
        return None
    before = blocks[next(pc for pc in predecessors if pc != last)]
    if before.kind != "next" or before.end != h:
        return None
    init, move, bound, test = (code[pc] for pc in (h - 4, h, h + 4, h + 8))
    counter, temp, limit = init.dest, move.dest, bound.dest
    if (len({0, counter, temp, limit}) != 4 or init.op != "addiw" or init.args[1:] != (0, 0)
            or move.op != "addi" or move.args[1:] != (counter, 0)
            or bound.op != "addiw" or bound.args[1] or bound.args[2] <= 0
            or test.op != "bgeu" or test.args[:2] != (temp, limit)):
        return None
    # The immediate fits in twelve signed bits, so increment cannot wrap.
    copy, advance = code[body.end - 12], code[body.end - 8]
    if (any(code[pc].dest == counter for pc in range(last, body.end - 12, 4))
            or copy.op != "addi" or copy.args != (temp, counter, 0)
            or advance.op != "addiw" or advance.args != (counter, temp, 1)):
        return None
    return bound.args[2] + 1


def _frames(blocks: dict[int, Block], roots: set[int], code: dict[int, Word]) -> dict[int, int]:
    """Forward edges must establish a unique direct frame before cost evaluation."""
    incoming = dict.fromkeys(roots, copy_returns._ENTRY)
    peaks = {}
    for pc, block in blocks.items():
        if pc not in incoming:
            raise ValueError(f"{pc:#x}: block lacks a forward frame context")
        state = incoming[pc]
        peak = state.frame
        for address in range(pc, block.end, 4):
            word = code[address]
            state = copy_returns._transfer(address, state, (word.op, word.args),
                                           registers=(*word.reads, word.dest))
            peak = max(peak, state.frame)
        for target in _flow(block):
            if incoming.setdefault(target, state) != state:
                raise ValueError(f"{pc:#x}: incompatible frame at {target:#x}")
        peaks[pc] = peak
    return peaks


def _bounded(pc: int, n: int) -> int:
    if n > _MAX:
        raise ValueError(f"{pc:#x}: copy cost overflow")
    return n


def _max(a: Cost, b: Cost) -> Cost:
    return Cost(max(a.instructions, b.instructions), max(a.stack_bytes, b.stack_bytes))


def check(text: bytes, base: int, entries: Mapping[str, int], proof: Certificate, plan: Plan,
          visits: tuple[int, ...], stack_limit: int, *, require_aliases: bool = False,
          write_stack: tal_copy_stack.Write | None = None,
          read_stack: tal_copy_stack.Read | None = None) -> Checked:
    """Check conditional costs for every public entry and private prologue."""
    code = verify(text, base, entries, proof)
    blocks = {b.start: b for b in proof.blocks if b.kind != "guard"}
    roots = set(entries.values()) | {pc for pc, w in code.items() if w.op == "cmove" and w.args[1] == 2}
    headers, scopes = _structure(blocks, roots, plan, visits)
    predecessors: dict[int, set[int]] = {pc: set() for pc in blocks}
    targets = set(entries.values())
    protected: dict[int, frozenset[int]] = {}
    for block in blocks.values():
        if block.kind == "call":
            targets.add(block.targets[0])
        for dest in _flow(block):
            predecessors[dest].add(block.start)
    peaks = _frames(blocks, roots, code)
    if (type(stack_limit) is not int or not 0 <= stack_limit <= _MAX
            or len(plan.order) != len(blocks) or any(type(pc) is not int for pc in plan.order)
            or set(plan.order) != blocks.keys()):
        raise ValueError("invalid copy cost order or stack limit")

    costs: dict[int, Cost] = {}
    exits: dict[int, Cost] = {}
    limits: dict[int, int] = {}
    for pc in plan.order:
        block = blocks[pc]
        scope = scopes[pc]
        count = (block.end - pc) // 4
        peak = peaks[pc]
        if block.kind == "call":
            callee = costs.get(block.targets[0])
            if callee is None:
                raise ValueError(f"{pc:#x}: wrong call order or recursion")
            count = _bounded(pc, count + callee.instructions)
            peak = _bounded(pc, peak + callee.stack_bytes)

        tail = Cost(0, 0)
        for target in _flow(block):
            if target <= pc:  # the validated latch edge
                continue
            if target not in costs:
                raise ValueError(f"{pc:#x}: successor out of order")
            if len(scopes[target]) < len(scope):
                header = scope[-1]
                exits[header] = _max(exits.get(header, Cost(0, 0)), costs[target])
            else:
                tail = _max(tail, costs[target])
        count = _bounded(pc, count + tail.instructions)
        peak = max(peak, tail.stack_bytes)
        if pc in headers:
            # Charge the longest body on every visit, including a final
            # partial visit. The longest continuation runs only once.
            if pc not in exits:
                raise ValueError(f"{pc:#x}: loop lacks an exit")
            inferred = _counted(headers[pc], code, blocks, predecessors[pc], roots)
            if inferred is None:
                inferred = tal_copy_induction.infer(headers[pc], code, blocks, predecessors, targets, protected)
            if (inferred is None) != bool(headers[pc].visits):
                raise ValueError(f"{pc:#x}: required structural bound or unexpected premise")
            limits[pc] = inferred or headers[pc].visits
            count = _bounded(pc, count * limits[pc])
            count = _bounded(pc, count + exits[pc].instructions)
            peak = max(peak, exits[pc].stack_bytes)
        if peak > stack_limit:
            raise ValueError(f"{pc:#x}: frame chain exceeds stack grant")
        costs[pc] = Cost(count, peak)
    aliases = None
    if protected or require_aliases or write_stack is not None or read_stack is not None:
        aliases = tal_copy_stack.check(code, dict(entries), stack_limit, protected=protected,
                                       blocks=proof.blocks, write=write_stack, read=read_stack)
    return Checked({pc: costs[pc] for pc in sorted(roots)}, limits, code, aliases)
