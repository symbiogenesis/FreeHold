# SPDX-License-Identifier: Apache-2.0
"""Use CheriAsm with the [encoder table](../generated/dialect-table.json) from [Sail](dialectgen.py)."""

from pathlib import Path
from typing import Final

from . import corpus
from .assembly_sources import dialect as shared
from .dialectgen import TABLE as TABLE_PATH

ABI_NAMES = shared.ABI_NAMES
CSRS = shared.CSRS
KINDS = shared.KINDS
REGISTERS = shared.REGISTERS
SCRS = shared.SCRS
VERSION = shared.VERSION
VREGISTERS = shared.VREGISTERS
AsmError = shared.AsmError
Require = shared.Require
Row = shared.Row
Slot = shared.Slot
load = shared.load

__all__ = [
    "ABI_NAMES", "CSRS", "ISA", "KINDS", "MNEMONICS", "REGISTERS", "SCRS", "TABLE", "TABLE_PATH",
    "VERSION", "VREGISTERS", "AsmError", "Require", "Row", "Slot", "encode", "signature",
]

ISA: Final = load(corpus.find_root(Path(__file__).resolve()) / TABLE_PATH)
TABLE: Final = ISA.table
MNEMONICS = tuple(sorted(TABLE))


def _load(root: Path) -> dict[str, Row]:
    """Read a selected checkout again for receipt comparisons."""
    return load(root / TABLE_PATH).table


def signature(mnemonic: str) -> tuple[str, ...]:
    return ISA.signature(mnemonic)


def encode(mnemonic: str, operands: list[int], pc: int) -> int:
    return ISA.encode(mnemonic, operands, pc)
