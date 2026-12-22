# SPDX-License-Identifier: Apache-2.0
"""Check direct-call stack displacement in the [installed copy object](../composer/README.md#standalone-copy-installation).

This computation assumes intact saved pointers and links. It explores both
branch arms, including untaken ones, and rejects back edges with a different
stack state. It does not decide alias safety or any TAL judgment.
"""

import struct
from collections import Counter
from dataclasses import dataclass
from typing import Any

from vos import composition_packet, dialect


@dataclass(frozen=True)
class _Instruction:
    name: str
    operands: tuple[int, ...]


def _instructions(code: bytes, inventory: dict[str, Any]) -> dict[int, _Instruction]:
    """Round-trip every word through its recorded assembler row at its installed offset."""
    body = inventory["body_bytes"]
    names = inventory["opcodes_by_word"]
    if (body <= 0 or body % 4 or len(code) != body + inventory["guard_bytes"]
            or len(code) != 4 * len(names) or Counter(names) != inventory["counts"]):
        raise ValueError("copy instruction population differs")
    instructions = {}
    for index, ((word,), name) in enumerate(zip(struct.iter_unpack("<I", code), names, strict=True)):
        pc = index * 4
        row = dialect.TABLE.get(name)
        if row is None or not composition_packet._row_matches_word(word, row):
            raise ValueError(f"copy opcode differs at {pc:#x}")
        operands = [composition_packet._decode_slot(word, slot) + (pc if slot.kind == "sym" else 0)
                    for slot in row.slots]
        if dialect.encode(name, operands, pc) != word:
            raise ValueError(f"copy word failed re-encoding at {pc:#x}")
        if (pc >= body) != (name == "ebreak"):
            raise ValueError(f"copy breakpoint guard differs at {pc:#x}")
        if pc < body:
            instructions[pc] = _Instruction(name, tuple(operands))
    return instructions


def _bounds(instructions: dict[int, _Instruction], exports: dict[str, int]) -> dict[int, int]:
    """The compiled C precedes both assembly adapters and has one return per routine."""
    first = exports["vos_copy_init"]
    starts = {0, *exports.values()}
    for pc, op in instructions.items():
        if op.name == "cjalr":
            if op.operands != (0, 1, 0):
                raise ValueError(f"non-return indirect copy transfer at {pc:#x}")
            if pc < first:
                starts.add(pc + 4)
    if not starts <= instructions.keys():
        raise ValueError("copy routine starts outside the executable body")
    ordered = sorted(starts)
    bounds = dict(zip(ordered, [*ordered[1:], len(instructions) * 4], strict=True))
    # Initialization without an explicit generation falls through to the next export.
    generation = exports["vos_copy_init_generation"]
    if bounds[first] != generation or generation != first + 4:
        raise ValueError("copy initializer entry pair differs")
    bounds[first] = bounds[generation]
    return bounds


def _routine(instructions: dict[int, _Instruction], start: int, end: int,
             peaks: dict[int, int], covered: set[int], calls: dict[int, int], *, compiled: bool) -> int:
    """Compute maximum nested displacement from this entry, allowing only earlier callees."""
    pending = [(start, 0)]
    states: dict[int, int] = {}
    peak = 0
    returned = False
    # Compiled routines save csp then cra. The handwritten adapters reverse the pair.
    saved_sp, saved_link, temp = (0, 8, 30) if compiled else (8, 0, 5)
    pair = (temp, 1) if compiled else (1, temp)
    saves = (_Instruction("sc", (pair[0], 0, 2)), _Instruction("sc", (pair[1], 8, 2)))
    while pending:
        pc, depth = pending.pop()
        if not start <= pc < end or pc % 4:
            raise ValueError(f"copy transfer leaves its routine or is unaligned at {pc:#x}")
        if pc in states:
            if states[pc] != depth:
                raise ValueError(f"copy stack displacement differs at join {pc:#x}")
            continue
        states[pc] = depth
        covered.add(pc)
        op = instructions[pc]
        args = op.operands
        if op == _Instruction("cmove", (temp, 2)) and pc + 16 <= end:
            change = instructions[pc + 4]
            if change.name == "cincoffsetimm" and change.operands[:2] == (2, 2):
                frame = -change.operands[2]
                if depth or frame <= 0 or frame % 16 or (instructions[pc + 8], instructions[pc + 12]) != saves:
                    raise ValueError(f"invalid copy frame or saved pair at {pc:#x}")
                covered.update(range(pc + 4, pc + 16, 4))
                peak = max(peak, frame)
                pending.append((pc + 16, frame))
                continue
        if op == _Instruction("lc", (1, saved_link, 2)):
            if (not depth or pc + 12 > end or instructions[pc + 4] != _Instruction("lc", (2, saved_sp, 2))
                    or instructions[pc + 8].name != "cjalr"):
                raise ValueError(f"copy return lacks its saved pair at {pc:#x}")
            covered.update((pc + 4, pc + 8))
            returned = True
            continue
        if op.name == "cjalr":
            if depth:
                raise ValueError(f"copy return omits frame restoration at {pc:#x}")
            returned = True
            continue
        row = dialect.TABLE[op.name]
        if op.name == "cjal":
            link, target = args
            if link == 0:
                pending.append((target, depth))
                continue
            if link != 1 or not depth or target not in peaks:
                raise ValueError(f"copy call lacks a protected link or earlier routine at {pc:#x}")
            calls[pc] = target
            peak = max(peak, depth + peaks[target])
        elif row.ctor == "BTYPE":
            pending.append((args[-1], depth))
        elif row.slots and row.slots[0].name in ("rd", "cd") and args[0] in (1, 2):
            raise ValueError(f"unexpected copy stack or link write at {pc:#x}")
        elif row.ctor in ("STORE", "StoreCapImm") and args[2] == 2:
            width = {"sb": 1, "sw": 4, "sd": 8, "sc": 8}.get(op.name)
            if width is None or args[1] % width or not 16 <= args[1] <= depth - width:
                raise ValueError(f"copy stack store can overwrite saved pair or exceed frame at {pc:#x}")
        elif row.ctor == "AMO" and args[2] == 2:
            raise ValueError(f"copy atomic uses the stack register at {pc:#x}")
        pending.append((pc + 4, depth))
    if not returned:
        raise ValueError(f"copy routine has no return at {start:#x}")
    return peak


def inspect(code: bytes, inventory: dict[str, Any], exports: dict[str, int], allowance: int) -> dict[str, Any]:
    """Compare the per-entry structural bound with the private stack grant at both layouts."""
    instructions = _instructions(code, inventory)
    peaks: dict[int, int] = {}
    covered: set[int] = set()
    calls: dict[int, int] = {}
    for start, end in _bounds(instructions, exports).items():
        peaks[start] = _routine(instructions, start, end, peaks, covered, calls,
                                compiled=start < exports["vos_copy_init"])
    if covered != instructions.keys():
        raise ValueError(f"copy stack analysis left uncovered instructions at {min(instructions.keys() - covered):#x}")
    exported = {name: peaks[offset] for name, offset in exports.items()}
    if max(exported.values()) > allowance:
        raise ValueError("copy private stack grant is smaller than the static displacement")
    return {"grant_bytes": allowance, "entry_bytes": exported, "body_words": len(covered),
            "routines": [{"offset": pc, "peak_bytes": peak} for pc, peak in peaks.items()],
            "calls": [{"from": pc, "to": target} for pc, target in sorted(calls.items())],
            "assumes_intact_saved_pointers_and_links": True}
