# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Write and inspect fixed-address ELF64 RISC-V executables.

Each retained section has one load segment. Symbols name absolute addresses.
The physical-load readers check extents and permissions independently.
"""

import struct
from bisect import bisect_right
from collections.abc import Iterator, Mapping, Sequence, Set
from dataclasses import dataclass, field
from itertools import pairwise
from math import gcd
from operator import itemgetter
from pathlib import Path
from typing import NamedTuple

EM_RISCV = 243
ET_EXEC = 2

PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4

SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 1, 2, 3, 8
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4

STB_LOCAL = 0
STB_GLOBAL = 1
STT_NOTYPE = 0

_ELF_IDENT = b"\x7fELF\x02\x01\x01"  # ELF64, little-endian, version 1
_ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
_SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
_SYMBOL = struct.Struct("<IBBHQQ")
_REGION_ADDRESS = itemgetter(0)
EHDR_SIZE, PHDR_SIZE = _ELF_HEADER.size, _PROGRAM_HEADER.size
SHDR_SIZE, SYM_SIZE = _SECTION_HEADER.size, _SYMBOL.size
_SHN_LORESERVE = 0xFF00
_ADDRESS_SPACE = 1 << 64


class _Header(NamedTuple):
    ident: bytes
    kind: int
    machine: int
    version: int
    entry: int
    phoff: int
    shoff: int
    flags: int
    ehsize: int
    phentsize: int
    phnum: int
    shentsize: int
    shnum: int
    shstrndx: int


class _ProgramHeader(NamedTuple):
    kind: int
    flags: int
    offset: int
    virtual: int
    physical: int
    file_size: int
    memory_size: int
    alignment: int


class _SectionHeader(NamedTuple):
    name: int
    kind: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    alignment: int
    entry_size: int


def _read_header(raw: bytes) -> _Header:
    if len(raw) < EHDR_SIZE:
        raise ValueError("ELF header is truncated")
    header = _Header(*_ELF_HEADER.unpack_from(raw))
    if (
        not header.ident.startswith(_ELF_IDENT)
        or header.kind != ET_EXEC
        or header.machine != EM_RISCV
        or header.version != 1
        or header.ehsize != EHDR_SIZE
    ):
        raise ValueError("image must be an ELF64 RISC-V executable")
    if (
        header.phentsize != PHDR_SIZE
        or not 0 < header.phnum < 0xFFFF
        or header.phoff < EHDR_SIZE
        or header.phoff + PHDR_SIZE * header.phnum > len(raw)
    ):
        raise ValueError("ELF program header table is invalid or truncated")
    return header


def _load_headers(raw: bytes, header: _Header) -> Iterator[_ProgramHeader]:
    """Check load extents without allocating copies of segment data."""
    for index in range(header.phnum):
        program = _ProgramHeader(
            *_PROGRAM_HEADER.unpack_from(raw, header.phoff + index * PHDR_SIZE)
        )
        if program.kind != PT_LOAD:
            continue
        if (
            program.file_size > program.memory_size
            or program.offset + program.file_size > len(raw)
            or program.physical + program.memory_size > _ADDRESS_SPACE
        ):
            raise ValueError("unexpected ELF load segment extent")
        yield program


@dataclass(frozen=True)
class LoadSegment:
    """One verified PT_LOAD segment in the ELF64 executable."""

    address: int
    flags: int
    data: bytes


@dataclass(frozen=True)
class FixedElfLoads:
    entry: int
    segments: tuple[LoadSegment, ...]

    def executable_image(self) -> "ExecutableImage":
        """Reuse the executable segments in the address order established by read_fixed_loads."""
        return ExecutableImage(
            tuple((seg.address, seg.data) for seg in self.segments if seg.flags == PF_R | PF_X)
        )


def read_fixed_loads(raw: bytes, *, allow_empty_loads: bool = False) -> FixedElfLoads:
    """Read disjoint, fully initialized physical loads, omitting allowed empty loads."""
    header = _read_header(raw)
    programs = list(_load_headers(raw, header))
    if not programs:
        raise ValueError("ELF executable has no load segments")
    for program in programs:
        if (
            program.physical != program.virtual
            or program.file_size != program.memory_size
            or (not program.memory_size and not allow_empty_loads)
        ):
            raise ValueError("unexpected ELF load segment extent")
        if program.flags not in (PF_R, PF_R | PF_X, PF_R | PF_W):
            raise ValueError("unexpected ELF load segment permissions")
    loads = [program for program in programs if program.memory_size]
    loads.sort(key=lambda seg: seg.physical)
    if any(left.physical + left.memory_size > right.physical for left, right in pairwise(loads)):
        raise ValueError("ELF load segments overlap")
    segments = tuple(
        LoadSegment(seg.physical, seg.flags, raw[seg.offset : seg.offset + seg.file_size])
        for seg in loads
    )
    return FixedElfLoads(header.entry, segments)


@dataclass(frozen=True)
class ExecutableImage:
    """Instruction lookup over validated executable regions in address order."""

    regions: tuple[tuple[int, bytes], ...]

    def word(self, pc: int) -> int | None:
        index = bisect_right(self.regions, pc, key=_REGION_ADDRESS)
        if not index or pc % 4:
            return None
        base, data = self.regions[index - 1]
        offset = pc - base
        if offset + 4 > len(data):
            return None
        return int.from_bytes(data[offset : offset + 4], "little")


class _SectionFlags:
    @property
    def writable(self) -> bool:
        raise NotImplementedError

    @property
    def executable(self) -> bool:
        raise NotImplementedError

    @property
    def flags(self) -> int:
        return (
            SHF_ALLOC
            | (SHF_WRITE if self.writable else 0)
            | (SHF_EXECINSTR if self.executable else 0)
        )

    @property
    def p_flags(self) -> int:
        return PF_R | (PF_W if self.writable else 0) | (PF_X if self.executable else 0)


@dataclass
class Section(_SectionFlags):
    """A loadable section built by a producer."""

    name: str
    addr: int
    data: bytearray = field(default_factory=bytearray)
    writable: bool = False
    executable: bool = False


@dataclass(frozen=True)
class FixedSection(_SectionFlags):
    """A placement of immutable package bytes."""

    name: str
    addr: int
    data: bytes
    writable: bool = False
    executable: bool = False


class _Strtab:
    def __init__(self) -> None:
        self.blob = bytearray(b"\0")

    def add(self, name: str) -> int:
        if "\0" in name:
            raise ValueError(f"ELF name contains NUL: {name!r}")
        if not name:
            return 0
        offset = len(self.blob)
        self.blob += name.encode() + b"\0"
        return offset


def _check_address(address: int, label: str) -> None:
    if type(address) is not int or not 0 <= address < _ADDRESS_SPACE:
        raise ValueError(f"ELF {label} address must be an unsigned 64-bit integer")


def elf_bytes(
    sections: Sequence[Section | FixedSection],
    symbols: Mapping[str, tuple[str, int]],
    entry: int,
    *,
    global_symbols: Set[str] | None = None,
) -> bytes:
    """Encode `sections` as one ELF64 executable.

    `symbols` maps a name to the section it belongs to and its absolute address.
    A symbol in no section would load as `SHN_UNDEF` and the emulator would skip
    it, so every symbol here names one. By default every symbol is global.
    Pass an explicit set to make the remaining symbols local.
    """
    _check_address(entry, "entry")
    # Keep empty sections referenced by symbols to avoid writing SHN_UNDEF.
    named = {section for section, _ in symbols.values()}
    sections = [s for s in sections if s.data or s.name in named]
    # The null section and three metadata tables also need ordinary section indices.
    if len(sections) + 4 >= _SHN_LORESERVE:
        raise ValueError("too many ELF sections for ordinary section numbering")
    # Symbols identify sections by name, and the loader finds .symtab by name.
    # Ambiguous names would silently bind either lookup to the wrong section.
    section_names = {".symtab", ".strtab", ".shstrtab"}
    for section in sections:
        _check_address(section.addr, f"section {section.name}")
        if section.addr + len(section.data) > _ADDRESS_SPACE:
            raise ValueError(f"ELF {section.name} section wraps its physical address extent")
        if section.name in section_names:
            raise ValueError(f"duplicate or reserved ELF section name: {section.name}")
        section_names.add(section.name)
    index_of = {s.name: i + 1 for i, s in enumerate(sections)}
    for name, (section_name, value) in symbols.items():
        _check_address(value, f"symbol {name}")
        if section_name not in index_of:
            raise ValueError(f"symbol {name} is in no emitted section")

    shstrtab, strtab = _Strtab(), _Strtab()
    # Section header names, in the order the headers are written.
    sh_names = [shstrtab.add("")] + [shstrtab.add(s.name) for s in sections]
    sh_names += [shstrtab.add(n) for n in (".symtab", ".strtab", ".shstrtab")]

    symtab = bytearray(SYM_SIZE)  # the null symbol
    locals_first: set[str] = set() if global_symbols is None else symbols.keys() - global_symbols
    first_global = 1 + len(locals_first)
    for binding, names in ((STB_LOCAL, locals_first), (STB_GLOBAL, symbols.keys() - locals_first)):
        for name in sorted(names):
            section_name, value = symbols[name]
            symtab += _SYMBOL.pack(
                strtab.add(name), (binding << 4) | STT_NOTYPE, 0, index_of[section_name], value, 0
            )

    # The file: headers, then each section's bytes at an aligned offset, then
    # the two string tables and the symbol table, then the section headers.
    offset = EHDR_SIZE + PHDR_SIZE * len(sections)
    sh_offsets: list[int] = []
    for section in sections:
        # Keep file offsets sixteen-byte aligned. The headers below declare
        # only the alignment the section's absolute address also satisfies.
        offset = _align_up(offset, 16)
        sh_offsets.append(offset)
        offset += len(section.data)

    tables: list[tuple[int, bytearray]] = []
    for blob in (symtab, strtab.blob, shstrtab.blob):
        offset = _align_up(offset, 8)
        tables.append((offset, blob))
        offset += len(blob)

    shoff = _align_up(offset, 8)

    header = _ELF_HEADER.pack(
        _ELF_IDENT,
        ET_EXEC,
        EM_RISCV,
        1,
        entry,
        EHDR_SIZE,
        shoff,
        0,
        EHDR_SIZE,
        PHDR_SIZE,
        len(sections),
        SHDR_SIZE,
        len(sections) + 4,
        len(sections) + 3,
    )
    parts: list[bytes | bytearray] = [header]
    # `sh_offsets` gets one entry per section above, so `strict` is asserting that
    # rather than testing it: a program header written against the wrong section's
    # offset produces an image that loads and is silently wrong.
    for section, file_offset in zip(sections, sh_offsets, strict=True):
        parts.append(
            _PROGRAM_HEADER.pack(
                PT_LOAD,
                section.p_flags,
                file_offset,
                section.addr,
                section.addr,
                len(section.data),
                len(section.data),
                gcd(section.addr, 16),
            )
        )

    cursor = EHDR_SIZE + PHDR_SIZE * len(sections)
    payloads = zip(sh_offsets, (section.data for section in sections), strict=True)
    for at, blob in (*payloads, *tables):
        parts.extend((bytes(at - cursor), blob))
        cursor = at + len(blob)
    parts.append(bytes(shoff - cursor))

    parts.append(bytes(SHDR_SIZE))  # the null section header
    for i, (section, file_offset) in enumerate(zip(sections, sh_offsets, strict=True)):
        parts.append(
            _SECTION_HEADER.pack(
                sh_names[i + 1],
                SHT_PROGBITS,
                section.flags,
                section.addr,
                file_offset,
                len(section.data),
                0,
                0,
                gcd(section.addr, 16),
                0,
            )
        )
    symtab_off, symtab_blob = tables[0]
    strtab_off, strtab_blob = tables[1]
    shstrtab_off, shstrtab_blob = tables[2]
    parts.append(
        _SECTION_HEADER.pack(
            sh_names[-3],
            SHT_SYMTAB,
            0,
            0,
            symtab_off,
            len(symtab_blob),
            len(sections) + 2,
            first_global,
            8,
            SYM_SIZE,
        )
    )
    parts.append(
        _SECTION_HEADER.pack(
            sh_names[-2], SHT_STRTAB, 0, 0, strtab_off, len(strtab_blob), 0, 0, 1, 0
        )
    )
    parts.append(
        _SECTION_HEADER.pack(
            sh_names[-1], SHT_STRTAB, 0, 0, shstrtab_off, len(shstrtab_blob), 0, 0, 1, 0
        )
    )
    return b"".join(parts)


def write_elf(
    path: Path,
    sections: Sequence[Section | FixedSection],
    symbols: Mapping[str, tuple[str, int]],
    entry: int,
    *,
    global_symbols: Set[str] | None = None,
) -> None:
    path.write_bytes(elf_bytes(sections, symbols, entry, global_symbols=global_symbols))


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _find_section(blob: bytes, header: _Header, name: str) -> _SectionHeader:
    if (
        header.shentsize != SHDR_SIZE
        or not 0 < header.shstrndx < header.shnum < _SHN_LORESERVE
        or header.shoff < EHDR_SIZE
        or header.shoff + header.shnum * SHDR_SIZE > len(blob)
    ):
        raise ValueError("ELF section header table is invalid or truncated")

    def section_at(index: int) -> _SectionHeader:
        return _SectionHeader(*_SECTION_HEADER.unpack_from(blob, header.shoff + index * SHDR_SIZE))

    strings = section_at(header.shstrndx)
    if strings.kind != SHT_STRTAB or strings.offset + strings.size > len(blob):
        raise ValueError("invalid ELF section-name string table")
    names = blob[strings.offset : strings.offset + strings.size]
    if not names.startswith(b"\0") or not names.endswith(b"\0"):
        raise ValueError("ELF section-name string table must start and end with NUL")
    needle = name.encode() + b"\0"
    match = None
    for index in range(header.shnum):
        section = section_at(index)
        if section.name >= len(names):
            raise ValueError("ELF section name is outside the string table")
        if names.startswith(needle, section.name):
            if match is not None:
                raise ValueError(f"ELF must contain exactly one {name} section")
            match = section
    if match is None:
        raise ValueError(f"ELF must contain exactly one {name} section")
    return match


def read_only_section(blob: bytes, name: str) -> Section:
    """Read an allocated section and verify the bytes the physical loader sees.

    This accepts the position-fixed ELF64 RISC-V format the in-tree writer emits.
    A section header alone is no loading evidence: exactly one read-only,
    non-executable PT_LOAD must carry all its bytes, and no other load segment
    may overwrite its physical extent, including with a zero-filled tail.
    """
    if "\0" in name:
        raise ValueError("ELF section name contains NUL")
    header = _read_header(blob)
    section = _find_section(blob, header, name)
    address, size = section.address, section.size
    if (
        section.kind != SHT_PROGBITS
        or size == 0
        or section.flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR) != SHF_ALLOC
    ):
        raise ValueError(f"ELF {name} section must be allocated, read-only and non-executable")
    if address + size > _ADDRESS_SPACE:
        raise ValueError(f"ELF {name} section wraps its physical address extent")
    if section.offset + size > len(blob):
        raise ValueError("ELF extent exceeds the image bytes")
    view = memoryview(blob)
    data = view[section.offset : section.offset + size]
    loaded = False
    for program in _load_headers(blob, header):
        physical = program.physical
        if (
            not program.memory_size
            or physical >= address + size
            or address >= physical + program.memory_size
        ):
            continue
        if loaded:
            raise ValueError(f"ELF load segments overlap {name}")
        if (
            physical > address
            or physical + program.file_size < address + size
            or program.flags & (PF_R | PF_W | PF_X) != PF_R
        ):
            raise ValueError(f"ELF {name} needs a complete read-only, non-executable load segment")
        start = program.offset + address - physical
        if start != section.offset and view[start : start + size] != data:
            raise ValueError(f"ELF load segment substitutes {name} bytes")
        loaded = True
    if not loaded:
        raise ValueError(f"ELF {name} is not physically loaded")
    return Section(name, address, bytearray(data))
