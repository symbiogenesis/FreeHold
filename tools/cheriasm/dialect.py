# SPDX-License-Identifier: Apache-2.0
# Adapted for CheriAsm from HoldFast and FreeHold.
"""Load an explicit generated table and supply the authored fence instruction."""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

VERSION: Final = 1

# Architectural and ABI names for the 32 merged integer/capability registers.
ABI_NAMES: Final = (
    "zero",
    "ra",
    "sp",
    "gp",
    "tp",
    "t0",
    "t1",
    "t2",
    "s0",
    "s1",
    "a0",
    "a1",
    "a2",
    "a3",
    "a4",
    "a5",
    "a6",
    "a7",
    "s2",
    "s3",
    "s4",
    "s5",
    "s6",
    "s7",
    "s8",
    "s9",
    "s10",
    "s11",
    "t3",
    "t4",
    "t5",
    "t6",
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
CSRS: Final[dict[str, int]] = {
    "mstatus": 0x300,
    "misa": 0x301,
    "mie": 0x304,
    "mtvec": 0x305,
    "mepc": 0x341,
    "mcause": 0x342,
    "mtval": 0x343,
    "mip": 0x344,
    "mvendorid": 0xF11,
    "marchid": 0xF12,
    "mimpid": 0xF13,
    "mhartid": 0xF14,
    "mconfigptr": 0xF15,
    "vstart": 0x008,
    "vxsat": 0x009,
    "vxrm": 0x00A,
    "vcsr": 0x00F,
    "vl": 0xC20,
    "vtype": 0xC21,
    "vlenb": 0xC22,
    "dcsr": 0x7B0,
    "dpc": 0x7B1,
    "dscratch0": 0x7B2,
    "dscratch1": 0x7B3,
}

# Special Capability Registers (SCRs) addressed by `cspecialrw`.
SCRS: Final[dict[str, int]] = {"pcc": 0b00000, "mtcc": 0b11100, "mtdc": 0b11101, "mepcc": 0b11111}


def _vregisters() -> dict[str, int]:
    """Return vector register names `v0` through `v31`, separate from `REGISTERS`."""
    return {f"v{number}": number for number in range(32)}


VREGISTERS: Final[dict[str, int]] = _vregisters()


class AsmError(Exception):
    """Assembly diagnostic with optional source name and one-based line number."""

    def __init__(self, detail: str, *, source: str | None = None, line: int | None = None) -> None:
        self.detail = detail
        self.source = source
        self.line = line
        location = source
        if line is not None:
            location = f"{source}:{line}" if source is not None else f"line {line}"
        super().__init__(f"{location}: {detail}" if location is not None else detail)


# ---------------------------------------------------------------------------
# Encoding table structures

type _Piece = tuple[int, int, int, int]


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
    pieces: tuple[_Piece, ...]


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
    "reg": "register",
    "vreg": "vector register",
    "vm": "vector mask",
    "csr": "CSR address",
    "scr": "special capability register",
    "imm": "",
    "sym": "displacement",
    "mem": "",
    "mem0": "",
    "index": "",
    "v0": "",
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
            Slot(kind="imm", name="pred", width=4, signed=False, align=1, pieces=((27, 24, 3, 0),)),
            Slot(kind="imm", name="succ", width=4, signed=False, align=1, pieces=((23, 20, 3, 0),)),
        ),
        requires=(),
    )


_COMPOSITES: Final[dict[str, tuple[str, ...]]] = {
    "mem": ("imm", "reg"),
    "mem0": ("reg",),
    "index": ("reg", "reg", "imm"),
    "v0": (),
}


def _validate(row: Row) -> None:
    """Reject gaps, overlapping fields and constraints the encoder cannot enforce."""
    if not 0 <= row.mask < 1 << 32 or row.word & ~row.mask:
        raise ValueError("invalid fixed bits")
    expected = tuple(kind for spec in row.signature for kind in _COMPOSITES.get(spec, (spec,)))
    if any(spec not in KINDS for spec in row.signature) or expected != tuple(
        s.kind for s in row.slots
    ):
        raise ValueError("operand signature disagrees with encoding slots")
    used = row.mask
    names: set[str] = set()
    for slot in row.slots:
        if not slot.name or slot.name in names:
            raise ValueError("ambiguous operand name")
        names.add(slot.name)
        if (
            not 1 <= slot.width <= 32
            or not 0 < slot.align < 1 << slot.width
            or slot.align & (slot.align - 1)
        ):
            raise ValueError("invalid operand width or alignment")
        source = slot.align - 1
        for hi, lo, top, bottom in slot.pieces:
            if not (
                0 <= lo <= hi < 32 and 0 <= bottom <= top < slot.width and hi - lo == top - bottom
            ):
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
        if guard.kind not in ("in", "ne") or guard.operand not in names or not guard.values:
            raise ValueError("invalid operand constraint")


type _JSON = dict[str, _JSON] | list[_JSON] | str | int | float | None


def _unique(pairs: list[tuple[str, _JSON]]) -> dict[str, _JSON]:
    result: dict[str, _JSON] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _object(value: _JSON) -> dict[str, _JSON]:
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _array(value: _JSON) -> list[_JSON]:
    if not isinstance(value, list):
        raise ValueError("expected a JSON array")
    return value


def _scalar[T](value: object, expected: type[T]) -> T:
    # JSON true and false must never stand in for integers.
    if not isinstance(value, expected) or (expected is int and isinstance(value, bool)):
        raise ValueError(f"expected {expected.__name__}, got {type(value).__name__}")
    return value


def _piece(value: _JSON) -> _Piece:
    hi, lo, top, bottom = (_scalar(index, int) for index in _array(value))
    return hi, lo, top, bottom


def _slot(value: _JSON) -> Slot:
    item = _object(value)
    return Slot(
        kind=_scalar(item["kind"], str),
        name=_scalar(item["name"], str),
        width=_scalar(item["width"], int),
        signed=_scalar(item["signed"], bool),
        align=_scalar(item["align"], int),
        pieces=tuple(_piece(piece) for piece in _array(item["pieces"])),
    )


def _require(value: _JSON, guard: str) -> Require:
    kind, operand, values = _array(value)
    return Require(
        _scalar(kind, str),
        _scalar(operand, str),
        tuple(_scalar(v, int) for v in _array(values)),
        guard,
    )


def _row(value: _JSON) -> Row:
    record = _object(value)
    guard = _scalar(record["guard"], str)
    row = Row(
        ctor=_scalar(record["ctor"], str),
        site=_scalar(record["site"], str),
        word=_scalar(record["word"], int),
        mask=_scalar(record["mask"], int),
        guard=guard,
        signature=tuple(_scalar(kind, str) for kind in _array(record["signature"])),
        slots=tuple(_slot(slot) for slot in _array(record["slots"])),
        requires=tuple(_require(req, guard) for req in _array(record["requires"])),
    )
    _validate(row)
    return row


def matches_encoding(row: Row, word: int) -> bool:
    """Match fixed bits and the table's encoded operand restrictions for a 32-bit word."""
    if type(word) is not int or not 0 <= word < (1 << 32) or word & row.mask != row.word:
        return False
    for requirement in row.requires:
        slot = next(slot for slot in row.slots if slot.name == requirement.operand)
        value = 0
        for high, low, _, source_low in slot.pieces:
            value |= ((word >> low) & ((1 << (high - low + 1)) - 1)) << source_low
        if slot.signed and value & (1 << (slot.width - 1)):
            value -= 1 << slot.width
        if (value in requirement.values) != (requirement.kind == "in"):
            return False
    return True


def _operand_text(slot: Slot, value: int) -> str:
    """Keep diagnostics below Python's integer-to-decimal conversion limit."""
    bits = value.bit_length()
    text = str(value) if bits <= 128 else f"({bits} bits)"
    return f"{KINDS.get(slot.kind) or slot.name} {text}"


def _fit(slot: Slot, value: int) -> int:
    """Validate alignment and range, returning the masked bit pattern."""
    if slot.align > 1 and value % slot.align:
        raise AsmError(f"{_operand_text(slot, value)} is not a multiple of {slot.align}")
    # The width includes the low bits fixed to zero by alignment.
    span = 1 << slot.width
    low = -(span // 2) if slot.signed else 0
    high = low + span - slot.align
    if not low <= value <= high:
        raise AsmError(f"{_operand_text(slot, value)} is outside [{low}, {high}]")
    return value & (span - 1)


def _required(row: Row, mnemonic: str, slot: Slot, value: int) -> None:
    """Check constraints on the signed or unsigned operand before masking."""
    for want in row.requires:
        if slot.name != want.operand or (value in want.values) == (want.kind == "in"):
            continue
        spelled = ", ".join(str(v) for v in want.values)
        limit = "no" if want.kind == "ne" else "only"
        raise AsmError(
            f"{mnemonic} takes {limit} {slot.name} of {spelled}: the "
            f"model decodes it only `when {want.guard}`"
        )


@dataclass(frozen=True)
class Dialect:
    """An instruction table and its encoder, including the authored fence row."""

    table: dict[str, Row]

    def signature(self, mnemonic: str) -> tuple[str, ...]:
        """Return the expected operand-kind tuple for `mnemonic` in source order."""
        return self.table[mnemonic].signature

    def encode(self, mnemonic: str, operands: Sequence[int], pc: int) -> int:
        """Encode `mnemonic` with resolved `operands` at `pc` into a 32-bit instruction word."""
        if mnemonic not in self.table:
            raise AsmError(f"no instruction {mnemonic}")
        row = self.table[mnemonic]
        if len(operands) != len(row.slots):
            raise AsmError(f"{mnemonic} takes {len(row.slots)} operands, given {len(operands)}")
        if type(pc) is not int:
            raise AsmError("instruction address must be an integer")
        word = row.word
        for slot, given in zip(row.slots, operands, strict=True):
            if type(given) is not int:
                raise AsmError(f"{mnemonic} operand {slot.name} must be an integer")
            # A guard on a target applies to the encoded displacement.
            operand = given - pc if slot.kind == "sym" else given
            if row.requires:
                _required(row, mnemonic, slot, operand)
            value = _fit(slot, operand)
            for _word_hi, word_lo, src_hi, src_lo in slot.pieces:
                run = (1 << (src_hi - src_lo + 1)) - 1
                word |= ((value >> src_lo) & run) << word_lo
        if not 0 <= word < (1 << 32):
            raise AssertionError(f"{mnemonic} encoded outside 32 bits: {word:#x}")
        return word


def load(path: Path) -> Dialect:
    """Load one versioned instruction set independently of other assemblers."""
    decoded = cast(_JSON, json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique))
    try:
        raw = _object(decoded)
        header, rows = _object(raw["header"]), _object(raw["rows"])
        version = _scalar(header["version"], int)
        admitted = _scalar(header["admitted"], int)
    except (ValueError, KeyError) as error:
        raise ValueError(f"{path} has an invalid dialect header") from error
    if version != VERSION:
        raise ValueError(f"{path} requires dialect table version {VERSION}")
    if not rows or admitted != len(rows):
        raise ValueError(f"{path} has an inconsistent instruction count")
    if "fence" in rows:
        raise ValueError("generated fence duplicates the authored encoding")

    table: dict[str, Row] = {}
    for name, record in rows.items():
        try:
            table[name] = _row(record)
        except (KeyError, ValueError) as error:
            raise ValueError(f"{path}: invalid instruction {name}: {error}") from error
    table["fence"] = _fence()
    return Dialect(table)
