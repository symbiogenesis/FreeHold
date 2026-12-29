# SPDX-License-Identifier: Apache-2.0
"""Bind the [shared assembler](../README.md#updating-cheriasm) to FreeHold's [Sail dialect](dialect.py)."""

from pathlib import Path
from typing import TYPE_CHECKING, override

from . import dialect
from .assembly_sources import asm as shared
from .dialect import AsmError

CANONICAL_BITS = shared.CANONICAL_BITS
DATA_BASE = shared.DATA_BASE
MASK64 = shared.MASK64
TEXT_BASE = shared.TEXT_BASE
Instr = shared.Instr
Site = shared.Site
Token = shared.Token
PSEUDOS = shared.PSEUDO_INSTRUCTIONS
Item = shared.AssemblyItem
Pseudo = shared.PseudoInstructionExpander

if TYPE_CHECKING:
    from cheriasm.image import Section

__all__ = [
    "CANONICAL_BITS", "DATA_BASE", "MASK64", "PSEUDOS", "TEXT_BASE", "AsmError", "Assembler",
    "Instr", "Item", "Pseudo", "Site", "Token", "assemble_file",
]


class Assembler(shared.Assembler):
    """Use the generated instruction table for every assembly unit."""

    def __init__(self, source: str, name: str = "<source>", *,
                 text_base: int = TEXT_BASE, data_base: int = DATA_BASE,
                 externals: dict[str, int] | None = None, section_limit: int | None = None) -> None:
        super().__init__(source, name, isa=dialect.ISA, text_base=text_base, data_base=data_base,
                         externals=externals, section_limit=section_limit)

    @override
    def assemble(self, *, record_sites: bool = False) -> tuple[list[Section], dict[str, tuple[str, int]], int]:
        """Build the per-instruction source map only for callers that consume it."""
        return super().assemble(record_sites=record_sites)


def assemble_file(source: Path, elf: Path, sites: list[Site] | None = None) -> int:
    return shared.assemble_file(source, elf, sites, isa=dialect.ISA)
