# SPDX-License-Identifier: Apache-2.0
"""Check specified operands in fixed-width text for [U-26](../../docs/assurance/encoding-validation.md#local-checks-and-first-instance)."""

import struct
from collections.abc import Mapping

from vos import composition_packet, dialect

type Instruction = tuple[str, tuple[int, ...]]


def inspect_text(text: bytes, base: int, required: Mapping[int, Instruction]) -> dict[int, Instruction]:
    """Recover each site's mnemonic and assembler operands, resolving PC-relative targets.

    Use the packet reader's field extraction and encoding guards. A unique
    round trip checks byte consistency only. Sail execution remains separate.
    """
    if not text or len(text) % 4 or base % 4 or not 0 <= base <= 2**64 - len(text):
        raise ValueError("expected aligned nonempty RV64 text without address wrap")
    sites: dict[int, Instruction] = {}
    for index, (word,) in enumerate(struct.iter_unpack("<I", text)):
        pc = base + 4 * index
        names = [name for name, row in dialect.TABLE.items()
                 if composition_packet._row_matches_word(word, row)]
        if len(names) != 1:
            raise ValueError(f"{pc:#x}: expected one encoding for {word:#010x}, found {names}")
        name = names[0]
        operands = tuple(composition_packet._decode_slot(word, slot) + (pc if slot.kind == "sym" else 0)
                         for slot in dialect.TABLE[name].slots)
        if dialect.encode(name, list(operands), pc) != word:
            raise ValueError(f"{pc:#x}: {name} operands do not reproduce {word:#010x}")
        sites[pc] = name, operands
    for pc, expected in required.items():
        if sites.get(pc) != expected:
            raise ValueError(f"{pc:#x}: expected {expected}, found {sites.get(pc)}")
    return sites
