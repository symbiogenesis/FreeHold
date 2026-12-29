# SPDX-License-Identifier: Apache-2.0
"""Bind the shared assembler, instruction table and ELF tools to the offline pin."""

import json

from cheriasm import asm, dialect, image, pin
from tests.harness import TOOLS, Case, ensure
from vos import asm as local_asm
from vos import assembly_sources
from vos import dialect as local_dialect
from vos import image as local_image


def _source_inventory() -> None:
    pin.verify(TOOLS)
    manifest = json.loads((TOOLS.parent / assembly_sources.PIN).read_bytes())
    expected = ("tools/cheriasm-pin.json", *(f"tools/cheriasm/{name}" for name in sorted(manifest["files"])))
    ensure(assembly_sources.PACKAGE == expected, "assembly receipts must cover the complete pinned package")
    ensure(assembly_sources.PACKAGE_DATA == (assembly_sources.PIN, "tools/cheriasm/py.typed"),
           "Python import closures also need the pin and typing marker")


def _consumer() -> None:
    unit = local_asm.Assembler("start: call start", "unit.s")
    ensure(isinstance(unit, asm.Assembler) and unit.isa is local_dialect.ISA
           and unit.isa == dialect.load(TOOLS.parent / local_dialect.TABLE_PATH),
           "assembler must use the local Sail table")
    sections, symbols, entry = unit.assemble(record_sites=True)
    site, = unit.sites
    ensure(site == asm.Site("unit#00000", entry, "cjal", 0xEF, 1, ".text"),
           "symbol expansion and site identity")
    ensure(local_image.elf_bytes is image.elf_bytes
           and local_image.read_fixed_loads is image.read_fixed_loads,
           "one shared physical image format")
    elf = local_image.elf_bytes(sections, symbols, entry)
    ensure(local_image.elf_bytes(*unit.assemble()) == elf and not unit.sites,
           "default assembly skips the map, clears prior sites and preserves the ELF")
    loads = local_image.read_fixed_loads(elf, allow_empty_loads=True)
    ensure(loads.entry == entry and loads.segments[0].data == site.word.to_bytes(4, "little"),
           "physical load agrees with the assembled site")


def cases() -> list[Case]:
    return [Case("offline CheriAsm source identity", _source_inventory),
            Case("shared assembler, local table and shared ELF", _consumer)]
