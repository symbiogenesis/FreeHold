# SPDX-License-Identifier: Apache-2.0
"""Check [decoder prerequisites](../../PLAN.md#dictionary-decoder) against canonical placement."""

from itertools import permutations

from tests.harness import Case, ensure
from vos import asm, compose, freezemodel


def _bit_budget() -> None:
    """Enumerate every integral slot width leaving room for a positive header."""
    reference = compose.Geometry()
    ensure(reference.bits == 128 and reference.escape_slots == 2, "reference geometry drift")
    for slots in (reference.slots, 8):
        feasible = []
        for width in range(1, reference.bits // slots + 1):
            header = reference.bits - slots * width
            if header < slots:
                continue
            if 2 * width >= asm.CANONICAL_BITS:
                feasible.append((header, width))
        # At seven slots a nine-bit header also fits, wasting two bits per
        # escape. Apply FD-2's no-waste constraint separately from capacity.
        ensure(feasible == ([(16, 16), (9, 17)] if slots == 7 else []),
               f"unexpected 128-bit capacity for {slots} slots: {feasible}")
        admitted = [(h, w) for h, w in feasible if all(freezemodel.slot_width_constraints(w))]
        ensure(admitted == ([(16, 16)] if slots == 7 else []), "unexpected FD-2 candidates")

    # The analytical model's header check alone cannot qualify an escape.
    narrow = compose.Geometry(header=8, slots=8, width=15)
    wide = compose.Geometry(header=8, slots=8, width=16)
    ensure(narrow.bits == reference.bits and narrow.escape_slots == 3
           and not freezemodel.slot_width_constraints(narrow.width)[0],
           "15-bit indices leave only 30 bits for a pair of slots")
    ensure(wide.escape_slots == 2 and wide.bits == 136, "escape starts also occupy storage")
    asm_input = asm.Assembler(".text\n_start:\n" + "addi t0, t0, 1\n" * 4)
    asm_input.assemble(record_sites=True)
    for geometry, last_bundle in ((reference, 1), (narrow, 1), (wide, 0)):
        placement = compose.compose(asm_input.sites, b"", geometry)
        ensure(placement.placed[-1].bundle == last_bundle, "unexpected four-escape packing")


def _frozen_rom() -> None:
    """Keep the padding word fixed and try all assignments of three immediate variants."""
    program = asm.Assembler(".text\n_start:\naddi zero, zero, 0\n" +
                            "".join(f"addi t0, t0, {n}\n" for n in range(1, 4)))
    sections, _, _ = program.assemble(record_sites=True)
    text = bytes(sections[0].data)
    rom = tuple(int.from_bytes(text[i:i + 4], "little") for i in range(0, len(text), 4))
    ensure(len(set(rom)) == 4, "the witness requires four distinct canonical words")
    for assignment in permutations(range(1, len(rom))):
        table = dict(zip(rom, (0, *assignment), strict=True))
        placed = compose.compose(program.sites, text, dictionary=table).placed
        ensure(len(placed) == len(rom) and all(not site.escape for site in placed),
               "the witness must decode exclusively through the ROM")
        for index, site in enumerate(placed):
            decoded = rom[int(site.entry)]
            ensure((decoded == site.site.word) == (table[rom[index]] == index),
                   "a moved index must change the meaning under the original ROM")


def cases() -> list[Case]:
    return [Case("escape-and-header-budget", _bit_budget),
            Case("permanent-rom-index-identity", _frozen_rom)]
