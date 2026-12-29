# SPDX-License-Identifier: Apache-2.0
"""Decode the copy product's canonical RV64 words without the assembler or its table.

The [profile trial](../admission/README.md#copy-block-certificates) stops at these
forms. Instruction roles follow the unified integer and capability register file.
"""

import struct
from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True)
class Word:
    op: str
    args: tuple[int, ...]
    reads: tuple[int, ...] = ()
    dest: int = 0


# Dispatch by format. In particular, the upper shift bits and atomic order
# are part of the operation, not unconstrained operand bits.
_R: Final = {
    0x0000003B: "addw", 0x4000003B: "subw", 0x40000033: "sub",
    0x00003033: "sltu", 0x00004033: "xor", 0x00005033: "srl",
    0x02000033: "mul", 0x2200005B: "cincoffset",
}
_I: Final = {
    0x0013: "addi", 0x001B: "addiw", 0x7013: "andi", 0x3013: "sltiu",
    0x4013: "xori", 0x105B: "cincoffsetimm", 0x0067: "cjalr",
}
_LOAD: Final = {0x4003: "lbu", 0x2003: "lw", 0x6003: "lwu", 0x3003: "ld", 0x200F: "lc"}
_STORE: Final = {0x0023: "sb", 0x2023: "sw", 0x3023: "sd", 0x4023: "sc"}
BRANCH: Final = {0x0063: "beq", 0x1063: "bne", 0x6063: "bltu", 0x7063: "bgeu"}


def _signed(bits: int, width: int) -> int:
    top = 1 << (width - 1)
    return (bits ^ top) - top


def decode(pc: int, raw: int) -> Word:
    """Return operands in assembly order, including absolute branch targets."""
    rd = (raw >> 7) & 31
    rs = (raw >> 15) & 31
    rt = (raw >> 20) & 31
    key = raw & 0x707F
    high = raw & 0xFE00707F
    imm = _signed(raw >> 20, 12)
    if high in _R:
        return Word(_R[high], (rd, rs, rt), (rs, rt), rd)
    if high == 0x0E00202F:
        return Word("amoswap.w.aqrl", (rd, rt, rs), (rt, rs), rd)
    if key in _I:
        return Word(_I[key], (rd, rs, imm), (rs,), rd)
    if key in _LOAD:
        if key == 0x200F and rd == 0:
            raise ValueError(f"{pc:#x}: reserved capability load destination")
        return Word(_LOAD[key], (rd, imm, rs), (rs,), rd)
    if key in _STORE:
        offset = _signed(((raw >> 25) << 5) | rd, 12)
        return Word(_STORE[key], (rt, offset, rs), (rt, rs))
    if key in BRANCH:
        offset = ((raw >> 31) << 12 | (raw >> 25 & 63) << 5
                  | (rd & 1) << 11 | rd & 30)
        return Word(BRANCH[key], (rs, rt, pc + _signed(offset, 13)), (rs, rt))
    if raw & 127 == 0x6F:
        offset = ((raw >> 31) << 20 | raw & 0xFF000
                  | (raw >> 20 & 1) << 11 | (raw >> 21 & 1023) << 1)
        return Word("cjal", (rd, pc + _signed(offset, 21)), (), rd)
    if raw & 127 == 0x37:
        return Word("lui", (rd, _signed(raw >> 12, 20)), (), rd)
    if raw & 0xFC00707F in (0x1013, 0x5013):
        return Word("slli" if key == 0x1013 else "srli", (rd, rs, raw >> 20 & 63), (rs,), rd)
    if raw & 0xFFF0707F == 0xFEA0005B:
        return Word("cmove", (rd, rs), (rs,), rd)
    if raw & 0xF00FFFFF == 0x0F:
        return Word("fence", (raw >> 24 & 15, raw >> 20 & 15))
    if raw == 0x00100073:
        return Word("ebreak", ())
    raise ValueError(f"{pc:#x}: unsupported copy instruction {raw:#010x}")


def extent(text: bytes, base: int) -> dict[int, Word]:
    if (type(base) is not int or not text or base % 4 or len(text) % 4
            or not 0 <= base <= (1 << 64) - len(text)):
        raise ValueError("invalid RV64 copy extent")
    return {pc: decode(pc, raw) for pc, (raw,) in
            zip(range(base, base + len(text), 4), struct.iter_unpack("<I", text), strict=True)}
