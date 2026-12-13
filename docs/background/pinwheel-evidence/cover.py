#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Replay the [residue cover and deadline counterexample](README.md#a-cover-that-misses-a-service-deadline)."""

import argparse
import hashlib
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from vos.pyversion import require_supported

SOLUTION = "8d89533dc403b4f50693bbef4f6a0c1bd75aeb7904fbce7c9069d2b9f4bdf513"


def classes(path: Path) -> dict[int, int]:
    """Read the displayed formula only. Each distinct modulus names one agent."""
    with path.open("rb") as stream:
        data = stream.read(16_384)
        if stream.read(1) or hashlib.sha256(data).hexdigest() != SOLUTION:
            raise ValueError("expected the pinned raw HYM004 solution")
    formula = data.partition(rb"\mathcal C=\{")[2].partition(rb"\}")[0]
    residues: dict[int, int] = {}
    for a, m in re.findall(rb"\(([0-9]+),([0-9]+)\)", formula):
        modulus, residue = int(m), int(a)
        if modulus in residues or not 0 <= residue < modulus:
            raise ValueError("repeated modulus or invalid residue")
        residues[modulus] = residue
    if len(residues) != 59 or min(residues) != 6 or max(residues) >= 168:
        raise ValueError("unexpected HYM004 class family")
    return residues


def assign(residues: dict[int, int]) -> bytearray:
    """Smaller moduli win all ties. Zero denotes an uncovered slot."""
    period = math.lcm(*residues)
    frame = bytearray(period)
    for modulus in sorted(residues, reverse=True):
        frame[residues[modulus]::modulus] = bytes([modulus]) * (period // modulus)
    return frame


def covers_with_rest(frame: bytearray) -> bool:
    """Every slot is filled and each agent rests for at least its modulus."""
    if not frame or 0 in frame:
        return False
    first: dict[int, int] = {}
    last: dict[int, int] = {}
    for slot, agent in enumerate(frame):
        if agent in last and slot - last[agent] < agent:
            return False
        first.setdefault(agent, slot)
        last[agent] = slot
    return all(len(frame) + first[m] - last[m] >= m for m in first)


def replay(path: Path) -> None:
    residues = classes(path)
    frame = assign(residues)
    if not covers_with_rest(frame) or any(t % m != residues[m] for t, m in enumerate(frame)):
        raise ValueError("incomplete cover, ineligible grant or minimum-rest violation")
    demand = sum(len(frame) // m for m in residues)
    if demand <= len(frame) or frame[29] != 7 or frame[43] != 7 or 7 in frame[30:43]:
        raise ValueError("missing maximum-gap counterexample")
    if covers_with_rest(assign({2: 0, 4: 1})):
        raise ValueError("accepted an uncovered slot")
    if covers_with_rest(bytearray([2, 1, 2])):
        raise ValueError("missed minimum-rest violation at frame join")
    print(f"ok HYM004: {len(residues)} classes, max {max(residues)}, {len(frame)} slots covered, "
          f"minimum rests met, {demand} grants required for deadlines, task 7 misses slots 30-36")


if __name__ == "__main__":
    require_supported(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("solution", type=Path)
    try:
        replay(parser.parse_args().solution)
    except (ValueError, OSError) as error:
        sys.exit(f"FAIL HYM004: {error}")
