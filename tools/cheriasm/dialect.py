# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Load an explicit generated table and supply the authored fence instruction."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

VERSION = 1

# Architectural and ABI names for the 32 merged integer/capability registers.
ABI_NAMES = (
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
    "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
    "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
    "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
)


def _registers() -> dict[str, int]:
    """Map xN, cN, cxN, ABI and c-prefixed ABI register names to 0..31."""
    table: dict[str, int] = {}
    for number, abi in enumerate(ABI_NAMES):
        table[f"x{number}"] = number
        table[f"c{number}"] = number
        table[f"cx{number}"] = number
        table[abi] = number
        table[f"c{abi}"] = number
    table["fp"] = 8
    table["cfp"] = 8
    table["cnull"] = 0
    return table


REGISTERS: Final[dict[str, int]] = _registers()

# Named Control and Status Registers (CSRs) and their 12-bit addresses.
CSRS: dict[str, int] = {
    "mstatus": 0x300, "misa": 0x301, "mie": 0x304,
    "mtvec": 0x305, "mepc": 0x341,
    "mcause": 0x342, "mtval": 0x343, "mip": 0x344,
    "mvendorid": 0xF11, "marchid": 0xF12, "mimpid": 0xF13,
    "mhartid": 0xF14, "mconfigptr": 0xF15,
    "vstart": 0x008, "vxsat": 0x009, "vxrm": 0x00A, "vcsr": 0x00F,
    "vl": 0xC20, "vtype": 0xC21, "vlenb": 0xC22,
    "dcsr": 0x7B0, "dpc": 0x7B1, "dscratch0": 0x7B2, "dscratch1": 0x7B3,
}

# Special Capability Registers (SCRs) addressed by `cspecialrw`.
SCRS: dict[str, int] = {"pcc": 0b00000, "mtcc": 0b11100, "mtdc": 0b11101,
                        "mepcc": 0b11111}


def _vregisters() -> dict[str, int]:
    """Return vector register names `v0` through `v31` (kept distinct from integer/capability `REGISTERS`)."""
    return {f"v{number}": number for number in range(32)}


VREGISTERS: Final[dict[str, int]] = _vregisters()


class AsmError(Exception):
    """Error raised when an assembly source program violates syntax, operand, or layout constraints."""


# ---------------------------------------------------------------------------
# Encoding table structures

@dataclass(frozen=True)
class Slot:
    """Operand bit slices (word_hi, word_lo, src_hi, src_lo) and power-of-two alignment.
    Unshifted operands use align=1.
    """

    kind: str
    name: str
    width: int
    signed: bool
    align: int
    pieces: tuple[tuple[int, int, int, int], ...]


@dataclass(frozen=True)
class Require:
    """Operand guard constraint (`ne` or `in`) extracted from the model's `when` clause."""

    kind: str
    operand: str
    values: tuple[int, ...]
    guard: str


@dataclass(frozen=True)
class Row:
    """Encoding specification for one instruction mnemonic."""

    ctor: str
    site: str
    word: int
    mask: int
    guard: str
    signature: tuple[str, ...]
    slots: tuple[Slot, ...]
    requires: tuple[Require, ...]


# Human-readable labels for operand kinds in diagnostic messages.
KINDS: Final[dict[str, str]] = {
    "reg": "register", "vreg": "vector register", "vm": "vector mask",
    "csr": "CSR address", "scr": "special capability register",
    "imm": "", "sym": "displacement", "mem": "", "mem0": "", "index": "", "v0": "",
}


def _fence() -> Row:
    """Authored fence row fills operand slots absent from the model's assembly clause."""
    return Row(
        ctor="FENCE",
        site="model/model/extensions/I/base_insts.sail",
        word=0b0001111,
        mask=0xF00FFFFF,
        guard="",
        signature=("imm", "imm"),
        slots=(
            Slot(kind="imm", name="pred", width=4, signed=False, align=1,
                 pieces=((27, 24, 3, 0),)),
            Slot(kind="imm", name="succ", width=4, signed=False, align=1,
                 pieces=((23, 20, 3, 0),)),
        ),
        requires=(),
    )


_COMPOSITES = {"mem": ("imm", "reg"), "mem0": ("reg",), "index": ("reg", "reg", "imm"), "v0": ()}


def _validate(row: Row) -> None:
    """Reject gaps, overlapping fields and constraints the encoder cannot enforce."""
    if (type(row.mask) is not int or type(row.word) is not int
            or not 0 <= row.mask < 1 << 32 or row.word & ~row.mask):
        raise ValueError("invalid fixed bits")
    expected = tuple(kind for spec in row.signature for kind in _COMPOSITES.get(spec, (spec,)))
    if any(spec not in KINDS for spec in row.signature) or expected != tuple(s.kind for s in row.slots):
        raise ValueError("operand signature disagrees with encoding slots")
    used = row.mask
    names: set[str] = set()
    for slot in row.slots:
        if not isinstance(slot.name, str) or not slot.name or slot.name in names:
            raise ValueError("ambiguous operand name")
        names.add(slot.name)
        if (type(slot.signed) is not bool or type(slot.width) is not int or type(slot.align) is not int
                or not 1 <= slot.width <= 32
                or not 0 < slot.align < 1 << slot.width or slot.align & (slot.align - 1)):
            raise ValueError("invalid operand width, signedness or alignment")
        source = slot.align - 1
        for hi, lo, top, bottom in slot.pieces:
            if not (0 <= lo <= hi < 32 and 0 <= bottom <= top < slot.width and hi - lo == top - bottom):
                raise ValueError("invalid bit slice")
            run = (1 << (hi - lo + 1)) - 1
            if used & (run << lo) or source & (run << bottom):
                raise ValueError("overlapping bit slices")
            used |= run << lo
            source |= run << bottom
        if source != (1 << slot.width) - 1:
            raise ValueError("incomplete operand")
    if used != 0xFFFF_FFFF:
        raise ValueError("incomplete instruction")
    for guard in row.requires:
        if (guard.kind not in ("in", "ne") or guard.operand not in names or not guard.values
                or any(type(v) is not int for v in guard.values)):
            raise ValueError("invalid operand constraint")


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def matches_encoding(row: Row, word: int) -> bool:
    """Match fixed bits and the table's encoded operand restrictions for a 32-bit word."""
    if not 0 <= word < (1 << 32) or word & row.mask != row.word:
        return False
    for requirement in row.requires:
        slot = next(slot for slot in row.slots if slot.name == requirement.operand)
        value = 0
        for high, low, _, source_low in slot.pieces:
            value |= ((word >> low) & ((1 << (high - low + 1)) - 1)) << source_low
        if (value in requirement.values) != (requirement.kind == "in"):
            return False
    return True


def _fit(slot: Slot, value: int) -> int:
    """Validate `value`'s alignment and signed/unsigned range for `slot`, returning its masked bit pattern."""
    label = KINDS.get(slot.kind) or slot.name
    if slot.align > 1 and value % slot.align:
        raise AsmError(f"{label} {value} is not a multiple of {slot.align}")
    scaled = value // slot.align
    bits = slot.width - (slot.align.bit_length() - 1)
    low, high = (-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if slot.signed \
        else (0, (1 << bits) - 1)
    if not low <= scaled <= high:
        raise AsmError(f"{label} {value} is outside "
                       f"[{low * slot.align}, {high * slot.align}]")
    return value & ((1 << slot.width) - 1)


def _required(row: Row, mnemonic: str, values: list[int]) -> None:
    """Verify that `values` satisfy all `Require` guard constraints on `row`."""
    for want in row.requires:
        for slot, value in zip(row.slots, values, strict=True):
            if slot.name != want.operand:
                continue
            spelled = ", ".join(str(v) for v in want.values)
            if want.kind == "ne" and value in want.values:
                raise AsmError(f"{mnemonic} takes no {slot.name} of {spelled}: the "
                               f"model decodes it only `when {want.guard}`")
            if want.kind == "in" and value not in want.values:
                raise AsmError(f"{mnemonic} takes {slot.name} of {spelled} and no "
                               f"other: the model decodes it only "
                               f"`when {want.guard}`")


@dataclass(frozen=True)
class Dialect:
    """An instruction table and its encoder, including the authored fence row."""

    table: dict[str, Row]

    def signature(self, mnemonic: str) -> tuple[str, ...]:
        """Return the expected operand-kind tuple for `mnemonic` in source order."""
        return self.table[mnemonic].signature

    def encode(self, mnemonic: str, operands: list[int], pc: int) -> int:
        """Encode `mnemonic` with resolved `operands` at `pc` into a 32-bit instruction word."""
        if mnemonic not in self.table:
            raise AsmError(f"no instruction {mnemonic}")
        row = self.table[mnemonic]
        if len(operands) != len(row.slots):
            raise AssertionError(f"{mnemonic} places {len(row.slots)} operands and was "
                                 f"handed {len(operands)}")
        _required(row, mnemonic, operands)
        word = row.word
        for slot, given in zip(row.slots, operands, strict=True):
            # Convert `sym` target addresses into PC-relative displacements.
            value = _fit(slot, given - pc if slot.kind == "sym" else given)
            for _word_hi, word_lo, src_hi, src_lo in slot.pieces:
                run = (1 << (src_hi - src_lo + 1)) - 1
                word |= ((value >> src_lo) & run) << word_lo
        if not 0 <= word < (1 << 32):
            raise AssertionError(f"{mnemonic} encoded outside 32 bits: {word:#x}")
        return word


def load(path: Path) -> Dialect:
    """Load one versioned instruction set independently of other assemblers."""
    raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    try:
        header, rows = raw["header"], raw["rows"]
        if type(header["version"]) is not int or header["version"] != VERSION:
            raise ValueError(f"{path} requires dialect table version {VERSION}")
        if (not isinstance(rows, dict) or not rows or type(header["admitted"]) is not int
                or header["admitted"] != len(rows)):
            raise ValueError(f"{path} has an inconsistent instruction count")
        if "fence" in rows:
            raise ValueError("generated fence duplicates the authored encoding")
    except (TypeError, KeyError) as error:
        raise ValueError(f"{path} has an invalid dialect header") from error

    table: dict[str, Row] = {}
    for name, record in rows.items():
        try:
            row = Row(
                ctor=record["ctor"], site=record["site"], word=record["word"],
                mask=record["mask"], guard=record["guard"], signature=tuple(record["signature"]),
                slots=tuple(Slot(kind=s["kind"], name=s["name"], width=s["width"],
                                 signed=s["signed"], align=s["align"],
                                 pieces=tuple(tuple(piece) for piece in s["pieces"]))
                            for s in record["slots"]),
                requires=tuple(Require(kind, operand, tuple(values), record["guard"])
                               for kind, operand, values in record["requires"]),
            )
            _validate(row)
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path}: invalid instruction {name}: {error}") from error
        table[name] = row
    table["fence"] = _fence()
    return Dialect(table)
