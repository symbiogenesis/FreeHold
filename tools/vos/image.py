# SPDX-License-Identifier: Apache-2.0
"""FreeHold's fixed-address [ELF writer and physical-load readers](../README.md#updating-cheriasm)."""

from .assembly_sources import image as shared

EHDR_SIZE = shared.EHDR_SIZE
EM_RISCV = shared.EM_RISCV
ET_EXEC = shared.ET_EXEC
PF_R = shared.PF_R
PF_W = shared.PF_W
PF_X = shared.PF_X
PHDR_SIZE = shared.PHDR_SIZE
PT_LOAD = shared.PT_LOAD
SHDR_SIZE = shared.SHDR_SIZE
SHF_ALLOC = shared.SHF_ALLOC
SHF_EXECINSTR = shared.SHF_EXECINSTR
SHF_WRITE = shared.SHF_WRITE
SHT_NOBITS = shared.SHT_NOBITS
SHT_PROGBITS = shared.SHT_PROGBITS
SHT_STRTAB = shared.SHT_STRTAB
SHT_SYMTAB = shared.SHT_SYMTAB
STB_GLOBAL = shared.STB_GLOBAL
STT_NOTYPE = shared.STT_NOTYPE
SYM_SIZE = shared.SYM_SIZE
ExecutableImage = shared.ExecutableImage
FixedElfLoads = shared.FixedElfLoads
FixedSection = shared.FixedSection
LoadSegment = shared.LoadSegment
Section = shared.Section
elf_bytes = shared.elf_bytes
read_fixed_loads = shared.read_fixed_loads
read_only_section = shared.read_only_section
write_elf = shared.write_elf

__all__ = [
    "EHDR_SIZE", "EM_RISCV", "ET_EXEC", "PF_R", "PF_W",
    "PF_X", "PHDR_SIZE", "PT_LOAD", "SHDR_SIZE", "SHF_ALLOC",
    "SHF_EXECINSTR", "SHF_WRITE", "SHT_NOBITS", "SHT_PROGBITS", "SHT_STRTAB",
    "SHT_SYMTAB", "STB_GLOBAL", "STT_NOTYPE", "SYM_SIZE", "ExecutableImage",
    "FixedElfLoads", "FixedSection", "LoadSegment", "Section", "elf_bytes",
    "read_fixed_loads", "read_only_section", "write_elf",
]
