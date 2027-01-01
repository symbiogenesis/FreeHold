# SPDX-License-Identifier: Apache-2.0
"""Recognize the [compiled frame counters](../../docs/implementation/contracts/production-admission.md#private-loop-counters).

The block checker supplies closed, decoded blocks and the loop checker a
single entry and latch. Matching the lowering is intentionally restrictive.
Every unrecognized shape still requires an independent cost obligation.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from vos import copy_returns

if TYPE_CHECKING:
    from vos.tal_copy_certificate import Block, Certificate
    from vos.tal_copy_cost import Loop
    from vos.tal_copy_decode import Word

type _Pattern = tuple[tuple[str, tuple[int, ...]], ...]


@dataclass(frozen=True)
class AffineBound:
    bits: int
    start: int
    step: int
    limit: int
    body_iterations: int
    header_visits: int
    last_index: int | None


def affine(bits: int, start: int, step: int, limit: int) -> AffineBound:
    """Bound the [unsigned loop](../../docs/implementation/contracts/production-admission.md#affine-loop-certificates-at-installation)
    with a strict upper test. The certificate counts visits in 64 bits.
    """
    if type(bits) is not int or not 1 <= bits <= 64:
        raise ValueError("unsupported affine counter width")
    maximum = (1 << bits) - 1
    if any(type(x) is not int or not 0 <= x <= maximum for x in (start, step, limit)) or not step:
        raise ValueError("invalid unsigned affine operand")
    # Check the update after the last access too. A wrapped counter may
    # re-enter the body even when every preceding index was in range.
    iterations = 0 if limit <= start else 1 + (limit - start - 1) // step
    if iterations > (maximum - start) // step:
        raise ValueError("affine counter wraps")
    if iterations == (1 << 64) - 1:
        raise ValueError("affine header visit overflow")
    last = start + (iterations - 1) * step if iterations else None
    return AffineBound(bits, start, step, limit, iterations, iterations + 1, last)


def _body(block: Block, code: dict[int, Word]) -> _Pattern:
    return tuple((code[pc].op, code[pc].args) for pc in range(block.start, block.end, 4))


def check_staging(code: dict[int, Word], proof: Certificate, loop: Loop, entry: int) -> None:
    """Check the [shared byte loop](../../docs/implementation/contracts/production-admission.md#staging-and-delivery-in-the-compiled-copy-loop).

    The argument pass has checked every incoming call. Match this
    lowering's two short-circuit arms and the sole byte transfer, using
    the decoded block starts for every target. The index guard, seed
    and unit step also have independent checks in the argument pass.
    """
    blocks = [b for b in proof.blocks if b.start >= entry]
    if len(blocks) < 10:
        raise ValueError("incomplete staging routine")
    source, dest, failed, test, refuse, seed, head, body, success, restore = blocks[:10]
    if (source.start != entry or head.start != loop.header or body.start != loop.latch
            or any(entry <= pc < restore.end for _, pc in proof.entries)):
        raise ValueError("wrong staging routine boundary")
    for block in proof.blocks:
        if entry <= block.start < restore.end:
            continue
        for target in block.targets:
            if entry <= target < restore.end and not (
                    target == entry and block.kind == "call" and block.targets[0] == entry):
                raise ValueError("staging guard bypass")

    if (_body(source, code) != (
            ("cmove", (30, 2)), ("cincoffsetimm", (2, 2, -16)), ("sc", (30, 0, 2)), ("sc", (1, 8, 2)),
            ("addi", (15, 14, 0)), ("addi", (13, 13, 0)), ("bltu", (13, 15, failed.start)))
            or _body(dest, code) != (
                ("addi", (13, 14, 0)), ("addi", (11, 11, 0)), ("sltu", (11, 11, 13)), ("cjal", (0, test.start)))
            or _body(failed, code) != (("addiw", (11, 0, 1)),)
            or _body(test, code) != (("addi", (13, 11, 0)), ("beq", (13, 0, seed.start)))
            or _body(refuse, code) != (("addiw", (10, 0, 0)), ("cjal", (0, restore.start)))):
        raise ValueError("wrong staging checks or refusal result")

    # Both address increments must use the same current x5. In
    # particular an independently bounded offset is insufficient.
    if (_body(body, code) != (
            ("cmove", (11, 10)), ("addi", (15, 5, 0)), ("cincoffset", (13, 11, 15)),
            ("cmove", (15, 12)), ("addi", (11, 5, 0)), ("cincoffset", (15, 15, 11)),
            ("lbu", (15, 0, 15)), ("andi", (11, 15, 255)), ("sb", (11, 0, 13)),
            ("addi", (15, 5, 0)), ("addi", (5, 15, 1)), ("cjal", (0, head.start)))
            or _body(success, code) != (("addiw", (10, 0, 1)),)
            or _body(restore, code) != (("lc", (1, 8, 2)), ("lc", (2, 0, 2)), ("cjalr", (0, 1, 0)))):
        raise ValueError("wrong staging byte transfer or success result")


def _batch_limit(start: int, code: dict[int, Word], blocks: dict[int, Block],
                 incoming: dict[int, set[int]], entries: set[int]) -> int | None:
    """On the taken edge the invalid-view arm is impossible and the saved count is bounded."""
    if start in entries or len(incoming[start]) != 1:
        return None
    gate = blocks[next(iter(incoming[start]))]
    if (gate.start in entries or len(incoming[gate.start]) != 2 or gate.kind != "branch"
            or gate.targets[0] == start or gate.targets[1] != start or _body(gate, code) != (
                ("addi", (15, 10, 0)), ("beq", (15, 0, start)))):
        return None
    arms = sorted(incoming[gate.start])
    rejected = _body(blocks[arms[1]], code)
    compared = _body(blocks[arms[0]], code)
    if rejected != (("addiw", (10, 0, 1)),) or len(compared) != 5:
        return None
    limit = code[arms[0] + 8].args[-1]
    if compared != (
            ("ld", (13, 32, 2)), ("addi", (14, 13, 0)), ("addi", (31, 0, limit)),
            ("sltu", (10, 31, 14)), ("cjal", (0, gate.start))) or limit <= 0:
        return None
    return limit


def _adapter_limit(start: int, code: dict[int, Word], blocks: dict[int, Block],
                   incoming: dict[int, set[int]], entries: set[int]) -> int | None:
    """The exported unsigned guard must precede the frame prologue on every path."""
    if start in entries or len(incoming[start]) != 1:
        return None
    gate = blocks[next(iter(incoming[start]))]
    limit = code[gate.start].args[-1]
    if (gate.kind == "branch" and gate.targets[0] == start and gate.targets[1] != start
            and _body(gate, code) == (("addiw", (5, 0, limit)), ("bltu", (5, 12, gate.targets[1])))
            and limit > 0):
        return limit
    return None


def _scan_limit(head: Block, end: int, code: dict[int, Word], blocks: dict[int, Block],
                incoming: dict[int, set[int]], entries: set[int]) -> int | None:
    """The unsigned test exits at or before the mask, even when occupancy varies."""
    if head.kind != "call" or head.end in entries or incoming[head.end] != {head.start}:
        return None
    callee, test = blocks[head.targets[0]], blocks[head.end]
    if (callee.kind != "return" or callee.end - callee.start < 16 or test.kind != "branch"
            or test.end > end or _body(test, code) != (
                ("lw", (12, 16, 2)), ("addi", (15, 12, 0)), ("addi", (10, 10, 0)),
                ("bgeu", (15, 10, end)))):
        return None
    mask = code[callee.end - 16].args[-1]
    if mask > 0 and _body(callee, code)[-4:] == (
            ("andi", (10, 6, mask)), ("lc", (1, 8, 2)), ("lc", (2, 0, 2)), ("cjalr", (0, 1, 0))):
        return mask
    return None


def _increment(tail: _Pattern, offset: int, width: int) -> bool:
    load, add, store = ("lw", "addiw", "sw") if width == 4 else ("ld", "addi", "sd")
    if len(tail) < 3:
        return False
    read, update, write = tail[-3:]
    if read[0] == "addi":
        if len(tail) < 4 or read[1][2] != 0:
            return False
        source, original, _ = read[1]
        read = tail[-4]
    elif read[0] == load:
        source = original = read[1][0]
    else:
        return False
    if update[0] != add:
        return False
    result = update[1][0]
    return (0 not in (original, source, result)
            and read == (load, (original, offset, 2))
            and update == (add, (result, source, 1))
            and write == (store, (result, offset, 2)))


def infer(loop: Loop, code: dict[int, Word], blocks: dict[int, Block], incoming: dict[int, set[int]],
          entries: set[int], protected: dict[int, frozenset[int]]) -> int | None:
    """Return visits including the last test. Record the cells the alias pass must protect."""
    h, last = loop.header, loop.latch
    head, latch = blocks[h], blocks[last]
    if (h in entries or h == last or len(incoming[h]) != 2 or latch.kind != "jump"
            or latch.targets != (h,)):
        return None
    start = next(pc for pc in incoming[h] if pc != last)
    if blocks[start].kind != "next" or blocks[start].end != h:
        return None
    initial = _body(blocks[start], code)
    test = _body(head, code)
    tail = _body(latch, code)[:-1]
    end = latch.end
    limit = None
    if initial == (("addiw", (10, 0, 0)), ("sw", (10, 16, 2))):
        live = frozenset(range(16, 20))
        counter = (16, 4)
        if head.kind == "branch" and len(test) == 4:
            maximum = test[2][1][-1]
            if maximum >= 0 and test == (
                    ("lw", (12, 16, 2)), ("addi", (15, 12, 0)), ("addiw", (31, 0, maximum)),
                    ("bltu", (31, 15, end))):
                limit = maximum + 1
        else:
            limit = _scan_limit(head, end, code, blocks, incoming, entries)
    elif initial == (("addi", (10, 0, 0)), ("sd", (10, 16, 2))) and test == (
            ("ld", (10, 16, 2)), ("addi", (10, 10, 0)), ("ld", (12, 32, 2)),
            ("addi", (13, 12, 0)), ("bgeu", (10, 13, end))):
        live = frozenset((*range(16, 24), *range(32, 40)))
        counter = (16, 8)
        limit = _batch_limit(start, code, blocks, incoming, entries)
    elif initial == (
            ("cmove", (5, 2)), ("cincoffsetimm", (2, 2, -96)), ("sc", (1, 0, 2)), ("sc", (5, 8, 2)),
            ("sc", (10, 16, 2)), ("sc", (11, 24, 2)), ("sd", (12, 32, 2)), ("sc", (13, 40, 2)),
            ("sc", (14, 48, 2)), ("sd", (0, 56, 2))) and test == (
                ("ld", (5, 56, 2)), ("ld", (6, 32, 2)), ("beq", (5, 6, end))):
        live = frozenset((*range(32, 40), *range(56, 64)))
        counter = (56, 8)
        limit = _adapter_limit(start, code, blocks, incoming, entries)
    else:
        return None
    if limit is None or not _increment(tail, *counter):
        return None
    # The immediate is positive and at most 2047 (inclusive test adds
    # one). Neither a 32-bit nor a 64-bit unit counter can wrap first.
    for pc in range(h, end, 4):
        word = code[pc]
        if word.dest == 2 or pc in entries:
            return None
        if (pc != end - 8 and word.op in ("sc", "sw", "sd", "sb") and word.args[2] == 2
                and not live.isdisjoint(range(word.args[1], word.args[1] + copy_returns._WIDTH[word.op]))):
            raise ValueError(f"{pc:#x}: direct write to private loop state")
        protected[pc] = live | protected.get(pc, frozenset())
    return limit + 1
