# SPDX-License-Identifier: Apache-2.0
"""Standalone fixed-package exporter and raw-entry-exclusion gate for HoldFast packet code."""

import hashlib
import json
import re
import struct
from collections.abc import Mapping, Sequence
from functools import cache
from pathlib import Path
from typing import Any, Final, cast

from vos import (
    asm,
    copy_envelope,
    dialect,
    fixed_boot,
    fixed_composition,
    image,
    package_artifacts,
    schema,
)
from vos.jsonutil import unique_object

SCHEMA: Final = "verifiedos-holdfast-packet-package/1"
PACKAGE_ID: Final = "holdfast-packet-validator"
EXPORT_NAME: Final = "holdfast_packet_checked_entry"
CALL_LAYOUT_REL: Final = "interfaces/holdfast-packet-call.json"

CHECKED_ENTRY_SYMBOL: Final = "__holdfast_packet_checked_entry"
BOUND_CHECK_SYMBOL: Final = "__holdfast_packet_descriptor_bound_check"
REFUSAL_SYMBOL: Final = "__holdfast_packet_entry_refused"
RAW_ENTRY_SYMBOL: Final = "__holdfast_packet_raw_entry"
BODY_ENTRY_SYMBOL: Final = "PrepareAndValidatePacket"

SCALAR_COLD_BRANCH_WORD: Final = 0x022180D7
_SCALAR_SITE_FOLDERS: Final[frozenset[str]] = frozenset({"I", "M", "CHERI", "Zicsr"})
_PRIVILEGED_MNEMONICS: Final[frozenset[str]] = frozenset({"ebreak", "ecall", "mret", "wfi"})

_REQUIRED_SYMBOLS: Final[tuple[str, ...]] = (
    CHECKED_ENTRY_SYMBOL,
    BOUND_CHECK_SYMBOL,
    REFUSAL_SYMBOL,
    RAW_ENTRY_SYMBOL,
    BODY_ENTRY_SYMBOL,
)

_FORBIDDEN_EXPORT_NAMES: Final[frozenset[str]] = frozenset({
    RAW_ENTRY_SYMBOL,
    REFUSAL_SYMBOL,
    BOUND_CHECK_SYMBOL,
    BODY_ENTRY_SYMBOL,
    "holdfast_packet_raw_entry",
    "holdfast_packet_entry_refused",
})

# Each row gives the role, capability register, extent in bytes, and exact permissions.
_GUARD_SPECS: Final[tuple[tuple[str, int, int, int], ...]] = (
    ("arena", 10, 136, 6),
    ("result", 11, 56, 6),
    ("destination_descriptor", 12, 40, 6),
    ("packet_descriptor", 13, 40, 2),
)
_OBJECT_ALIGNMENT: Final = 8

_SOURCE_MARKER: Final = "# source-profile:"
_OPCODE_MASK: Final = 0x7F
_STORE_WIDTHS: Final = {
    dialect.TABLE["sb"]: 1, dialect.TABLE["sh"]: 2, dialect.TABLE["sw"]: 4,
    dialect.TABLE["sd"]: 8, dialect.TABLE["sc"]: 8,
}


class PacketPackageError(ValueError):
    """Raised when protected packet assembly, placement, or export violates package contracts."""


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _call_layout_digest(raw: bytes) -> str:
    """Bind the exact declaration after checking its layout against the protected ABI."""
    expected = {
        "schema": "vos.idl.holdfast-packet-call/1",
        "entry": EXPORT_NAME,
        "byte_order": "little",
        "object_alignment": _OBJECT_ALIGNMENT,
        "arguments": [
            {
                "role": role,
                "register": register,
                "bytes": size,
                "rights": {2: "read-only", 6: "read-write"}[permissions],
            }
            for role, register, size, permissions in _GUARD_SPECS
        ],
        "descriptor_fields": {
            "cursor": {"offset": 0, "bytes": 8},
            "logical_base": {"offset": 8, "bytes": 8},
            "length": {"offset": 16, "bytes": 8},
            "tag": {"offset": 24, "bytes": 4},
            "read_permission": {"offset": 28, "bytes": 4},
            "write_permission": {"offset": 32, "bytes": 4},
        },
        "result_fields": {
            "ok_flag": {"offset": 0, "bytes": 4},
            "error_code": {"offset": 4, "bytes": 4},
            "copied_bytes": {"offset": 8, "bytes": 8},
        },
        "returned_view_descriptor_offset": 16,
    }
    try:
        layout = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (UnicodeError, ValueError) as exc:
        raise PacketPackageError(f"invalid packet call layout: {exc}") from exc
    if not isinstance(layout, dict) or layout.keys() != expected.keys():
        raise PacketPackageError("invalid packet call layout: expected the fields of vos.idl.holdfast-packet-call/1")
    for field, value in expected.items():
        try:
            captured = package_artifacts.canonical(layout[field])
        except ValueError as exc:
            raise PacketPackageError(f"invalid packet call layout: {field}: {exc}") from exc
        if captured != package_artifacts.canonical(value):
            raise PacketPackageError(f"invalid packet call layout: {field} differs from the protected ABI")
    return _sha256_bytes(raw)


def extract_protected_stream(
    protected_dir: Path,
    *,
    expected_revision: str | None = None,
    report_bytes: bytes | None = None,
) -> tuple[str, dict[str, Any]]:
    """Extract and bind the standalone protected packet assembly stream from a protected-entry directory."""
    report_path = protected_dir / "report.json"
    try:
        raw = report_path.read_bytes() if report_bytes is None else report_bytes
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (OSError, ValueError) as exc:
        raise PacketPackageError(f"cannot read JSON object from {report_path}: {exc}") from exc
    if not isinstance(report, dict):
        raise PacketPackageError(f"expected JSON object in {report_path}")
    rev = report.get("producer_revision")
    if not isinstance(rev, str) or not re.fullmatch(r"[0-9a-f]{40}", rev):
        raise PacketPackageError(f"invalid producer_revision in {protected_dir / 'report.json'}")
    if expected_revision is not None and rev != expected_revision:
        raise PacketPackageError(f"protected report revision {rev} differs from expected {expected_revision}")

    cases = report.get("cases")
    if not isinstance(cases, dict):
        raise PacketPackageError("protected report missing cases object")
    for case_name in ("overlap", "short", "truncated"):
        case = cases.get(case_name)
        if not isinstance(case, dict):
            raise PacketPackageError(f"protected report missing case {case_name}")
        events = case.get("guard_memory_events")
        if type(events) is not int or events != 0:
            raise PacketPackageError(f"protected case {case_name} guard_memory_events must be integer 0")

    inputs: dict[str, bytes] = {}
    for rel, key in (
        ("packet_component.c", "component_sha256"),
        ("compiler/packet_component.i", "preprocessed_sha256"),
        ("compiler/packet_component.s", "component_assembly_sha256"),
    ):
        target = protected_dir / rel
        if not target.is_file():
            raise PacketPackageError(f"missing protected input: {target}")
        expected_sha = report.get(key)
        inputs[rel] = target.read_bytes()
        actual_sha = _sha256_bytes(inputs[rel])
        if actual_sha != expected_sha:
            raise PacketPackageError(f"{rel} SHA-256 {actual_sha} differs from report {expected_sha}")

    comp_s = inputs["compiler/packet_component.s"].decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    short_path = protected_dir / "short.s"
    if not short_path.is_file():
        raise PacketPackageError(f"missing protected assembly fixture: {short_path}")
    short_s = _case_assembly(short_path, cases["short"])
    guard_marker = f"{CHECKED_ENTRY_SYMBOL}:"
    if guard_marker not in short_s or _SOURCE_MARKER not in short_s:
        raise PacketPackageError(f"{short_path} missing guard or source-profile markers")
    start = short_s.index(guard_marker)
    comp_idx = short_s.index(_SOURCE_MARKER, start)
    guard_block = short_s[start:comp_idx]
    body_block = short_s[comp_idx:]
    if body_block.strip() != comp_s.strip():
        raise PacketPackageError("short.s packet component body differs from compiler/packet_component.s")

    for sibling in ("overlap.s", "truncated.s"):
        sib_path = protected_dir / sibling
        if not sib_path.is_file():
            continue
        sib_text = _case_assembly(sib_path, cases[sib_path.stem])
        if guard_marker not in sib_text or _SOURCE_MARKER not in sib_text:
            raise PacketPackageError(f"{sib_path} missing guard or source-profile markers")
        s_idx = sib_text.index(guard_marker)
        b_idx = sib_text.index(_SOURCE_MARKER, s_idx)
        if sib_text[s_idx:b_idx] != guard_block or sib_text[b_idx:].strip() != comp_s.strip():
            raise PacketPackageError(f"{sibling} differs from short.s protected component or guard")

    # vos.asm splits mnemonics on spaces, whereas CompCert emits tabs before operands.
    stream = (".text\n" + guard_block + "\n" + comp_s).replace("\t", " ")
    return stream, report


def _case_assembly(path: Path, case: Mapping[str, Any]) -> str:
    contents = path.read_bytes()
    expected_sha = case.get("assembly_sha256")
    if expected_sha is not None and _sha256_bytes(contents) != expected_sha:
        raise PacketPackageError(f"{path.name} SHA-256 differs from the protected-entry report")
    return contents.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


def guard_program(
    text_base: int,
    bound_check_addr: int,
    refusal_addr: int,
    raw_entry_addr: int,
) -> list[tuple[str, list[int]]]:
    """Generate the common guard for the assembled image and retired-call checks."""
    insns: list[tuple[str, list[int]]] = []
    observed_bound_pc: int | None = None
    for index, (role, cap_reg, expected_bytes, expected_perm) in enumerate(_GUARD_SPECS):
        insns.extend([
            ("cgettag", [5, cap_reg]),
            ("beq", [5, 0, refusal_addr]),
            ("cgetsealed", [5, cap_reg]),
            ("bne", [5, 0, refusal_addr]),
            ("cgetbase", [6, cap_reg]),
            ("cgetaddr", [5, cap_reg]),
            ("bne", [5, 6, refusal_addr]),
            ("andi", [5, 6, _OBJECT_ALIGNMENT - 1]),
            ("bne", [5, 0, refusal_addr]),
            ("cgetlen", [5, cap_reg]),
            ("addiw", [7, 0, expected_bytes]),
        ])
        if role == "packet_descriptor":
            observed_bound_pc = text_base + 4 * len(insns)
        insns.extend([
            ("bne", [5, 7, refusal_addr]),
            ("cgetperm", [5, cap_reg]),
            ("addiw", [7, 0, expected_perm]),
            ("bne", [5, 7, refusal_addr]),
        ])
        if index:
            insns.append(("bltu", [6, 28, refusal_addr]))
        insns.append(("addi", [28, 6, expected_bytes]))

    insns.append(("cjal", [0, raw_entry_addr]))
    expected_refusal_addr = text_base + 4 * len(insns)
    if observed_bound_pc != bound_check_addr:
        raise PacketPackageError(
            f"{BOUND_CHECK_SYMBOL} at {bound_check_addr:#x} differs from expected {observed_bound_pc}"
        )
    if expected_refusal_addr != refusal_addr:
        raise PacketPackageError(
            f"{REFUSAL_SYMBOL} at {refusal_addr:#x} differs from expected {expected_refusal_addr:#x}"
        )
    insns.extend([
        ("addiw", [10, 0, 1]),
        ("cjalr", [0, 1, 0]),
    ])
    return insns


def verify_guard_machine_code(
    rx: bytes,
    symbols: Mapping[str, tuple[str, int]],
    text_base: int,
) -> dict[str, int]:
    """Decode and verify the protected entry guard and refusal stub machine words."""
    addrs: dict[str, int] = {}
    for sym in _REQUIRED_SYMBOLS:
        if sym not in symbols:
            raise PacketPackageError(f"missing required packet symbol: {sym}")
        section, address = symbols[sym]
        if section != ".text":
            raise PacketPackageError(f"packet symbol {sym} must reside in .text, found {section}")
        if type(address) is not int or address % 4 or not text_base <= address <= text_base + len(rx) - 4:
            raise PacketPackageError(f"packet symbol {sym} must name an aligned instruction inside RX")
        addrs[sym] = address

    checked_addr = addrs[CHECKED_ENTRY_SYMBOL]
    bound_addr = addrs[BOUND_CHECK_SYMBOL]
    refusal_addr = addrs[REFUSAL_SYMBOL]
    raw_addr = addrs[RAW_ENTRY_SYMBOL]

    if checked_addr != text_base:
        raise PacketPackageError(
            f"{CHECKED_ENTRY_SYMBOL} must be at offset 0 ({text_base:#x}), found {checked_addr:#x}"
        )
    if not checked_addr < bound_addr < refusal_addr < raw_addr:
        raise PacketPackageError("packet guard symbols are not in checked < bound < refusal < raw order")

    program = guard_program(text_base, bound_addr, refusal_addr, raw_addr)
    guard_bytes = 4 * len(program)
    if len(rx) < guard_bytes:
        raise PacketPackageError("assembled RX bytes shorter than expected guard prologue")
    if not text_base + guard_bytes <= addrs[BODY_ENTRY_SYMBOL] < raw_addr:
        raise PacketPackageError("packet validator and raw wrapper must follow the entire guard and refusal stub")

    for idx, (op, operands) in enumerate(program):
        expected_word = dialect.encode(op, operands, text_base + 4 * idx)
        actual_word = int.from_bytes(rx[4 * idx : 4 * (idx + 1)], "little")
        if actual_word != expected_word:
            raise PacketPackageError(
                f"guard instruction word mismatch at offset {4 * idx:#x}: "
                f"{actual_word:#010x} != {expected_word:#010x}"
            )

    return {sym: addr - text_base for sym, addr in addrs.items()}


@cache
def _scalar_profile_rows_by_opcode() -> tuple[tuple[dialect.Row, ...], ...]:
    """Select rows whose fixed opcode bits agree with each 7-bit opcode."""
    buckets: list[list[dialect.Row]] = [[] for _ in range(_OPCODE_MASK + 1)]
    for name, row in dialect.TABLE.items():
        if name in _PRIVILEGED_MNEMONICS or (
            name != "fence" and not any(f"/{ext}/" in row.site for ext in _SCALAR_SITE_FOLDERS)
        ):
            continue
        mask = row.mask & _OPCODE_MASK
        opcode = row.word & _OPCODE_MASK
        if mask == _OPCODE_MASK:
            buckets[opcode].append(row)
        else:
            for candidate, bucket in enumerate(buckets):
                if candidate & mask == opcode:
                    bucket.append(row)
    return tuple(tuple(bucket) for bucket in buckets)


def _decode_slot(word: int, slot: dialect.Slot) -> int:
    value = 0
    for _word_hi, word_lo, src_hi, src_lo in slot.pieces:
        run = (1 << (src_hi - src_lo + 1)) - 1
        value |= ((word >> word_lo) & run) << src_lo
    if slot.signed and value & (1 << (slot.width - 1)):
        value -= 1 << slot.width
    return value


def _row_matches_word(word: int, row: dialect.Row) -> bool:
    if (word & row.mask) != row.word:
        return False
    if not row.requires:
        return True
    for want in row.requires:
        for slot in row.slots:
            if slot.name != want.operand:
                continue
            value = _decode_slot(word, slot)
            if want.kind == "ne" and value in want.values:
                return False
            if want.kind == "in" and value not in want.values:
                return False
    return True


def _verify_packet_transfers(
    words: list[int], rows: list[dialect.Row], offsets: Mapping[str, int],
) -> int:
    """Check calls and returns and bound the simultaneous bytes in canonical frames.

    The compiler emits single-return routines in callee-first order. Work in
    RX-relative bytes so the check applies at every byte-identical placement.
    Each routine owns its frame plus the largest nested requirement, including
    untaken calls. This assumes intact saved links and normal returns.
    """
    start = offsets[REFUSAL_SYMBOL] + 8
    raw = offsets[RAW_ENTRY_SYMBOL]
    body = offsets[BODY_ENTRY_SYMBOL]
    stack_bytes: dict[int, int] = {}
    epilogue = [
        dialect.encode("lc", [1, 8, 2], 0),
        dialect.encode("lc", [2, 0, 2], 0),
        dialect.encode("cjalr", [0, 1, 0], 0),
    ]
    for index in range(start // 4, len(words)):
        if rows[index].ctor != "CJALR":
            continue
        end = 4 * (index + 1)
        restore = end - 4 * len(epilogue)
        if restore < start + 16 or words[index - 2:index + 1] != epilogue:
            raise PacketPackageError(f"packet indirect transfer lacks a canonical return at {index * 4:#x}")
        first = start // 4
        frame = -_decode_slot(words[first + 1], dialect.TABLE["cincoffsetimm"].slots[2])
        if frame <= 0 or frame % 16 or words[first:first + 4] != [
            dialect.encode("cmove", [30, 2], 0),
            dialect.encode("cincoffsetimm", [2, 2, -frame], 0),
            dialect.encode("sc", [30, 0, 2], 0),
            dialect.encode("sc", [1, 8, 2], 0),
        ]:
            raise PacketPackageError(f"packet routine lacks a canonical stack and link save at {start:#x}")

        if start == body and end != raw:
            raise PacketPackageError("packet validator must end immediately before the raw wrapper")
        if start == raw:
            # The guard's success jump is the only edge into this wrapper.
            # Pass each checked argument unchanged to the validator exactly once.
            if body not in stack_bytes or end != len(words) * 4 or words[first + 4:index - 2] != [
                *(dialect.encode("cmove", [reg, reg], 0) for _, reg, _, _ in _GUARD_SPECS),
                dialect.encode("cjal", [1, body], restore - 4),
            ]:
                raise PacketPackageError("packet raw wrapper must call only the validator and return")
            nested = stack_bytes[body]
        else:
            nested = _verify_packet_edges(words, rows, start + 16, restore, stack_bytes, frame)
        stack_bytes[start] = frame + nested
        start = end

    if start != len(words) * 4 or raw not in stack_bytes or body not in stack_bytes:
        raise PacketPackageError("packet RX must end in a distinct validator and raw wrapper with no fallthrough")
    return stack_bytes[raw]


def _verify_packet_edges(
    words: list[int], rows: list[dialect.Row], begin: int, restore: int, callees: Mapping[int, int], frame: int,
) -> int:
    """Inspect every non-guard routine word, including untaken paths."""
    nested = 0
    for pc in range(begin, restore, 4):
        word, row = words[pc // 4], rows[pc // 4]
        if row.ctor in {"BTYPE", "CJAL"}:
            target = pc + _decode_slot(word, row.slots[-1])
            if target % 4 or not 0 <= target < len(words) * 4:
                raise PacketPackageError(f"packet transfer at {pc:#x} has an unaligned or external RX target")
            link = _decode_slot(word, row.slots[0]) if row.ctor == "CJAL" else 0
            if link:
                if link != 1 or target not in callees:
                    raise PacketPackageError(f"packet call at {pc:#x} must link through cra to an earlier routine")
                nested = max(nested, callees[target])
            elif not begin <= target <= restore:
                raise PacketPackageError(f"packet branch at {pc:#x} leaves its routine or bypasses link restoration")
        elif row.ctor == "CClear" or (
            row.slots and row.slots[0].name in {"rd", "cd"} and _decode_slot(word, row.slots[0]) in {1, 2}
        ):
            raise PacketPackageError(f"packet instruction at {pc:#x} can overwrite the stack or link register")
        elif row.ctor == "CIndexedStore" and _decode_slot(word, row.slots[1]) == 2:
            raise PacketPackageError(f"packet indexed stack store at {pc:#x} can overwrite saved links")
        elif row.ctor in {"STORE", "StoreCapImm"} and _decode_slot(word, row.slots[2]) == 2:
            width = _STORE_WIDTHS[row]
            offset = _decode_slot(word, row.slots[1])
            if offset % width or not 16 <= offset <= frame - width:
                raise PacketPackageError(f"packet stack store at {pc:#x} is outside the routine's local slots")
    return nested


def verify_scalar_profile_words(
    rx: bytes, text_base: int, *, offsets: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Check the scalar profile and, for a located component, all packet control transfers."""
    if not rx or len(rx) % 4:
        raise PacketPackageError("packet RX image must be a non-empty sequence of 32-bit instructions")
    rows_by_opcode = _scalar_profile_rows_by_opcode()
    words = [word for (word,) in struct.iter_unpack("<I", rx)]
    rows: list[dialect.Row] = []
    for index, word in enumerate(words):
        for row in rows_by_opcode[word & _OPCODE_MASK]:
            if _row_matches_word(word, row):
                rows.append(row)
                break
        else:
            off = index * 4
            pc = text_base + off
            raise PacketPackageError(
                f"out-of-profile instruction at offset {off:#x} (pc {pc:#x}): {word:#010x}"
            )
    profile: dict[str, Any] = {
        "instruction_count": len(rx) // 4,
        "scalar_profile_verified": True,
        "disallowed_words": 0,
    }
    if offsets is not None:
        profile["stack_bound_bytes"] = _verify_packet_transfers(words, rows, offsets)
    return profile


def _checked_code(rx: bytes, symbols: Mapping[str, tuple[str, int]], base: int) -> dict[str, Any]:
    offsets = verify_guard_machine_code(rx, symbols, base)
    profile = verify_scalar_profile_words(rx, base, offsets=offsets)
    return {
        "rx_bytes": len(rx),
        "rx_sha256": _sha256_bytes(rx),
        "offsets": offsets,
        "stack_bound_bytes": profile.pop("stack_bound_bytes"),
        "scalar_profile": profile,
    }


def _check_first_class_placements(
    bases: Sequence[int],
    rx_len: int,
    configuration_path: Path | None,
) -> None:
    if len(set(bases)) != len(bases):
        raise PacketPackageError("checked placements must be distinct")
    for base in bases:
        if type(base) is not int or base < 0 or base % 4 or base + rx_len > package_artifacts.ADDRESS_LIMIT:
            raise PacketPackageError(
                f"packet placement {base:#x} must be 4-byte aligned inside 36-bit physical space"
            )
    if configuration_path is None:
        return
    try:
        memory = fixed_boot._memory(configuration_path.read_bytes())
    except (OSError, ValueError) as exc:
        raise PacketPackageError(f"cannot read target memory configuration {configuration_path}: {exc}") from exc
    first_class_exec = [region for region in memory if region.memory_class == 0 and region.executable]
    if not first_class_exec:
        raise PacketPackageError("target configuration has no executable FirstClass memory region")
    for base in bases:
        end = base + rx_len
        if not any(region.base <= base and end <= region.base + region.size for region in first_class_exec):
            raise PacketPackageError(
                f"packet placement {base:#x}..{end:#x} falls outside executable FirstClass MainMemory"
            )


def assemble_standalone(
    stream: str,
    *,
    base: int = 0x80000000,
    check_placements: Sequence[int] = (0x80100000, 0x80200000),
    configuration_path: Path | None = None,
    elf_checks: Sequence[tuple[Path, int]] = (),
) -> dict[str, Any]:
    """Assemble standalone protected packet component and verify zero data and placement invariance."""
    try:
        (text, data), symbols, _ = asm.Assembler(stream, PACKAGE_ID, text_base=base).assemble()
    except (asm.AsmError, ValueError) as exc:
        raise PacketPackageError(f"failed to assemble standalone packet component: {exc}") from exc

    rx = bytes(text.data)
    if not rx:
        raise PacketPackageError("packet component produced empty .text")
    if data.data:
        raise PacketPackageError(f"packet component must not emit .data bytes (got {len(data.data)})")
    if any(section != ".text" for section, _ in symbols.values()):
        raise PacketPackageError("packet component symbols must reside exclusively in .text")

    checked = _checked_code(rx, symbols, base)
    all_bases = [base, *check_placements]
    _check_first_class_placements(all_bases, len(rx), configuration_path)

    for placed_base in check_placements:
        try:
            (p_text, p_data), p_symbols, _ = asm.Assembler(
                stream, f"{PACKAGE_ID}@{placed_base:#x}", text_base=placed_base
            ).assemble()
        except (asm.AsmError, ValueError) as exc:
            raise PacketPackageError(f"failed placement assembly at {placed_base:#x}: {exc}") from exc
        if bytes(p_text.data) != rx or p_data.data:
            raise PacketPackageError(f"packet placement at {placed_base:#x} changed RX bytes or emitted .data")
        expected_symbols = {
            name: (sec, placed_base + addr - base) for name, (sec, addr) in symbols.items()
        }
        if p_symbols != expected_symbols:
            raise PacketPackageError(f"packet placement at {placed_base:#x} altered relative symbol offsets")

    for elf_path, guard_pc in elf_checks:
        if not elf_path.is_file():
            raise PacketPackageError(f"missing ELF check target: {elf_path}")
        elf_img = copy_envelope.read_elf(elf_path.read_bytes())
        start = guard_pc - elf_img.text_base
        if start < 0 or start + len(rx) > len(elf_img.text):
            raise PacketPackageError(f"guard_pc {guard_pc:#x} out of .text range in {elf_path}")
        if elf_img.text[start : start + len(rx)] != rx:
            raise PacketPackageError(f"standalone packet RX bytes differ from ELF {elf_path} at {guard_pc:#x}")

    return {
        **checked,
        "rx": rx,
        "base": base,
        "checked_code_bases": all_bases,
        "symbols": symbols,
    }


def export_fixed_package(
    assembled: Mapping[str, Any],
    *,
    report: Mapping[str, Any],
    context: Mapping[str, str],
    call_layout_bytes: bytes,
    source_closure_bytes: bytes,
    contract_bytes: bytes,
    proofs: Mapping[str, Any],
    entry_offset: int | None = None,
    exports: Sequence[Mapping[str, Any]] | None = None,
    production_admission: bool = False,
) -> dict[str, Any]:
    """Build and schema-validate a fixed-package manifest excluding raw-entry exports."""
    if production_admission is not False:
        raise PacketPackageError("production_admission cannot be set True before installed wiring and admission")

    layout_digest = _call_layout_digest(call_layout_bytes)
    if context.get("descriptor", layout_digest) != layout_digest:
        raise PacketPackageError("fixed-package descriptor context differs from the call layout SHA-256")

    # A mutable assembly record can change between assembly and publication.
    checked = _checked_code(assembled["rx"], assembled["symbols"], assembled["base"])
    if any(assembled.get(key) != value for key, value in checked.items()):
        raise PacketPackageError("packet assembly metadata differs from the verified RX words")
    offsets = cast(dict[str, int], checked["offsets"])
    checked_offset = offsets[CHECKED_ENTRY_SYMBOL]
    raw_offset = offsets[RAW_ENTRY_SYMBOL]
    refusal_offset = offsets[REFUSAL_SYMBOL]
    bound_offset = offsets[BOUND_CHECK_SYMBOL]

    chosen_entry = checked_offset if entry_offset is None else entry_offset
    if type(chosen_entry) is not int or chosen_entry != checked_offset:
        raise PacketPackageError(
            f"fixed-package entry offset {chosen_entry!r} must equal {CHECKED_ENTRY_SYMBOL} ({checked_offset})"
        )

    export_list: list[dict[str, Any]] = (
        [{"name": EXPORT_NAME, "offset": checked_offset}]
        if exports is None
        else [dict(item) for item in exports]
    )
    for item in export_list:
        name = item.get("name")
        off = item.get("offset")
        if name in _FORBIDDEN_EXPORT_NAMES or off in (raw_offset, refusal_offset, bound_offset):
            raise PacketPackageError(f"forbidden internal/raw packet symbol exported: {item!r}")
    if len(export_list) != 1 or export_list[0].get("name") != EXPORT_NAME:
        raise PacketPackageError(
            f"fixed-package exports must contain only {EXPORT_NAME!r}; got {export_list!r}"
        )
    export_offset = export_list[0].get("offset")
    if type(export_offset) is not int or export_offset != checked_offset:
        raise PacketPackageError(
            f"{EXPORT_NAME} export offset {export_offset!r} must equal {checked_offset}"
        )

    rx_bytes = cast(int, checked["rx_bytes"])
    rx_sha = cast(str, checked["rx_sha256"])

    fixed_package: dict[str, Any] = {
        "schema_version": 1,
        "package_id": PACKAGE_ID,
        "context": {**context, "descriptor": layout_digest},
        "source_closure": {"sha256": _sha256_bytes(source_closure_bytes), "bytes": len(source_closure_bytes)},
        "contract": {"sha256": _sha256_bytes(contract_bytes), "bytes": len(contract_bytes)},
        "span": rx_bytes,
        "alignment": 4,
        "regions": [
            {
                "name": "text",
                "kind": "code",
                "offset": 0,
                "alignment": 4,
                "memory_class": 0,
                "object": {"sha256": rx_sha, "bytes": rx_bytes},
            }
        ],
        "entry": chosen_entry,
        "exports": export_list,
        "proofs": dict(proofs),
    }

    try:
        schema.validate(package_artifacts.SCHEMA, fixed_package)
    except ValueError as exc:
        raise PacketPackageError(f"fixed-package schema validation failed: {exc}") from exc

    package_canonical = package_artifacts.canonical(fixed_package)
    return {
        "schema": SCHEMA,
        "producer_revision": report.get("producer_revision"),
        "component_assembly_sha256": report.get("component_assembly_sha256"),
        "fixed_package": fixed_package,
        "fixed_package_sha256": _sha256_bytes(package_canonical),
        "rx_bytes": rx_bytes,
        "rx_sha256": rx_sha,
        "scalar_profile": checked["scalar_profile"],
        "checked_code_bases": list(cast(Sequence[int], assembled["checked_code_bases"])),
        "raw_entry_excluded_from_exports": True,
        "raw_entry_internal_offset": raw_offset,
        "production_admission": False,
        "installed_wiring": "pending-import-sentry-and-caller-derivation",
    }


def verify_composed_elf(placement: package_artifacts.Placement, expected_sha256: object) -> None:
    """Require the exact image with no symbol table exports beyond the package manifest."""
    canonical = image.elf_bytes(placement.sections, {}, placement.entry)
    if package_artifacts.digest(canonical) != expected_sha256:
        raise PacketPackageError("packet ELF differs from canonical composition without symbol aliases")


def compose_and_verify_fixed_package(
    root: Path,
    assembled: Mapping[str, Any],
    *,
    report: Mapping[str, Any],
    configuration_path: Path,
    compose_dir_rel: str,
    context: Mapping[str, str],
    call_layout_bytes: bytes,
    source_closure_bytes: bytes,
    contract_bytes: bytes,
    proofs: Mapping[str, Any],
    proof_objects: Mapping[str, bytes],
    production_admission: bool = False,
) -> dict[str, Any]:
    """Store a standalone packet package in CAS, compose its ELF, and validate layout and raw exclusion."""
    receipt = export_fixed_package(
        assembled,
        report=report,
        context=context,
        call_layout_bytes=call_layout_bytes,
        source_closure_bytes=source_closure_bytes,
        contract_bytes=contract_bytes,
        proofs=proofs,
        production_admission=production_admission,
    )
    fixed_package = cast(dict[str, Any], receipt["fixed_package"])
    rx = cast(bytes, assembled["rx"])
    rx_sha = cast(str, receipt["rx_sha256"])
    base = cast(int, assembled["base"])

    compose_dir = fixed_composition.store_path(root, compose_dir_rel)
    compose_dir.mkdir(parents=True, exist_ok=True)
    store_rel = f"{compose_dir_rel.rstrip('/')}/store"
    recipe_rel = f"{compose_dir_rel.rstrip('/')}/recipe.json"
    image_rel = f"{compose_dir_rel.rstrip('/')}/packet.elf"

    object_map: dict[str, bytes] = {
        rx_sha: rx,
        _sha256_bytes(source_closure_bytes): source_closure_bytes,
        _sha256_bytes(contract_bytes): contract_bytes,
    }
    proof_refs = [
        proofs["derivation_template"],
        proofs["correspondence"],
        *cast(Sequence[Mapping[str, Any]], proofs["hyperproperties"]),
    ]
    for ref in proof_refs:
        sha = cast(str, ref["sha256"])
        size = cast(int, ref["bytes"])
        blob = proof_objects.get(sha)
        if blob is None or len(blob) != size or _sha256_bytes(blob) != sha:
            raise PacketPackageError(f"missing or mismatched proof object bytes for {sha}")
        if sha == rx_sha:
            raise PacketPackageError("proof object digest cannot alias loadable packet RX bytes")
        object_map[sha] = blob

    content = package_artifacts.canonical(fixed_package)
    artifact = package_artifacts.Artifact(
        identity=package_artifacts.digest(content),
        manifest=content,
        objects=tuple(sorted(object_map.items())),
    )
    try:
        store_dir = fixed_composition.store_path(root, store_rel)
        package_artifacts.store(store_dir, artifact)
        memory = fixed_boot._memory(configuration_path.read_bytes())
        recipe_doc = {
            "schema_version": 1,
            "context": fixed_package["context"],
            "packages": [{"artifact": artifact.identity, "base": base}],
            "entry": artifact.identity,
            "memory": [
                {
                    "base": region.base,
                    "size": region.size,
                    "memory_class": region.memory_class,
                    "writable": region.writable,
                    "executable": region.executable,
                }
                for region in memory
            ],
        }
        recipe_path = root / recipe_rel
        recipe_path.write_bytes(package_artifacts.canonical(recipe_doc))
        produced = fixed_composition.compose(root, recipe_rel, store_rel, image_rel)

        observed: dict[str, object] = {}

        def _check_members(placements: tuple[package_artifacts.Placement, ...]) -> None:
            package_artifacts.validate_memory(placements, memory)
            matches = [item for item in placements if item.artifact.package_id == PACKAGE_ID]
            if len(placements) != 1 or len(matches) != 1:
                raise PacketPackageError("composed packet image must contain one holdfast-packet-validator")
            placement = matches[0]
            if len(placement.sections) != 1 or not placement.sections[0].executable:
                raise PacketPackageError("composed packet package must have a single executable section")
            section = placement.sections[0]
            if section.data != rx or section.addr != base:
                raise PacketPackageError("composed packet ELF section differs from verified RX bytes")
            if dict(placement.exports) != {EXPORT_NAME: base} or placement.entry != base:
                raise PacketPackageError("composed packet exports or entry violate raw-entry exclusion")
            verify_composed_elf(placement, cast(dict[str, str], produced["image"])["sha256"])
            declared = placement.artifact.document()["regions"][0]
            if declared["memory_class"] != 0:
                raise PacketPackageError("composed packet region must be placed in FirstClass memory")
            observed["static_storage"] = {
                "loaded_bytes_by_memory_class": {
                    "FirstClass": {"code": len(section.data), "rodata": 0, "initializer": 0},
                    "SecondClass": {"code": 0, "rodata": 0, "initializer": 0},
                },
                "package_reservations": {
                    PACKAGE_ID: {
                        "artifact": placement.artifact.identity,
                        "base": placement.base,
                        "bytes": placement.span,
                    }
                },
            }

        binding = fixed_composition.validate(
            root, recipe_rel, store_rel, image_rel, check_members=_check_members
        )
    except (OSError, ValueError, package_artifacts.PackageError) as exc:
        raise PacketPackageError(f"fixed-package packet composition failed: {exc}") from exc

    if binding["image"] != produced["image"]:
        raise PacketPackageError("composed packet ELF changed before validation")

    receipt["composed_image"] = {
        "store": store_rel,
        "recipe": recipe_rel,
        "recipe_sha256": binding["recipe_sha256"],
        "image": binding["image"],
        "artifact": artifact.identity,
        "static_storage": observed["static_storage"],
    }
    return receipt
