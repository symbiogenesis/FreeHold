# SPDX-License-Identifier: Apache-2.0
"""Expected provisional dictionary decode vectors, packed independently of the decoders."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from itertools import combinations, pairwise
from struct import Struct

DICTIONARY = (0x00000013, 0x12300093, 0x45600113, 0x78900193)
DEFAULT_INDICES = (0, 1, 2, 3, 1, 2, 0)
ESCAPES = (0x70100213, 0x71200293, 0x72300313, 0x73400393, 0x74500413, 0x75600493)
BUNDLE_LAYOUT = Struct("<8H")

type Result = tuple[bool, int, int]
type Vector = tuple[int, int, Result]

TRAP: Result = (True, 0, 0)


def legal_layouts() -> dict[int, tuple[int, ...]]:
    return {
        sum(1 << start for start in starts): starts
        for count in range(4)
        for starts in combinations(range(6), count)
        if all(right - left >= 2 for left, right in pairwise(starts))
    }


def bundle_word(header: int, indices: list[int]) -> int:
    return int.from_bytes(BUNDLE_LAYOUT.pack(header, *indices), "little")


def vectors(*, full: bool = False) -> Iterator[Vector]:
    layouts = legal_layouts()
    invalid_headers = {1 << bit for bit in range(6, 16)} | {3 << bit for bit in range(5)}
    headers = range(1 << 16) if full else sorted(layouts.keys() | invalid_headers)
    for header in headers:
        slots = list(DEFAULT_INDICES)
        if header in layouts:
            results = [(False, DICTIONARY[index], 1) for index in slots]
            for start in layouts[header]:
                word = ESCAPES[start]
                slots[start:start + 2] = Struct("<2H").unpack(word.to_bytes(4, "little"))
                results[start:start + 2] = [(False, word, 2), TRAP]
        else:
            results = [TRAP] * len(slots)
        bundle = bundle_word(header, slots)
        for slot, result in enumerate([*results, TRAP]):
            yield bundle, slot, result

    indices = range(1 << 16) if full else (*range(len(DICTIONARY)), 4, 5, 255, 256, 0x7FFF, 0x8000, 0xFFFF)
    for index in indices:
        result = (False, DICTIONARY[index], 1) if index < len(DICTIONARY) else TRAP
        # Check every allocated word in every slot. In the exhaustive run,
        # distribute the unallocated indices across all slots.
        slot_positions = (index % 7,) if full and index >= len(DICTIONARY) else range(7)
        for slot in slot_positions:
            slots = list(DEFAULT_INDICES)
            slots[slot] = index
            yield bundle_word(0, slots), slot, result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="cover every 16-bit header and index")
    args = parser.parse_args()
    for bundle, slot, (trap, word, occupied) in vectors(full=args.full):
        print(f"{bundle:032x} {slot:x} {trap:d} {word:08x} {occupied:x}")


if __name__ == "__main__":
    main()
