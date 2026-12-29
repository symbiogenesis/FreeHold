# SPDX-License-Identifier: Apache-2.0
"""Compare both assembler tables on every word of the protected packet component."""

import tempfile
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from vos import (
    asm,
    dialect,
    encoding_sites,
    holdfast_packet_history,
    holdfast_q25ba,
    package_artifacts,
)
from vos import composition_packet as packet
from vos.assembly_sources import dialect as cheriasm


def _compare_words(rx: bytes, base: int, producer: cheriasm.Dialect) -> int:
    """Resolve PC-relative operands at the linked address, including unretired instructions."""
    sites = encoding_sites.inspect_text(rx, base, {})
    for pc, (name, operands) in sites.items():
        offset = pc - base
        word = int.from_bytes(rx[offset:offset + 4], "little")
        matches = [op for op, row in producer.table.items() if packet._row_matches_word(word, row)]
        if matches != [name]:
            raise packet.PacketPackageError(f"{pc:#x}: HoldFast encodings {matches} differ from {name}")
        row = producer.table[name]
        local = dialect.TABLE[name]
        # A Sail source location can move without changing the instruction.
        if replace(row, site=local.site) != local:
            raise packet.PacketPackageError(f"{pc:#x}: HoldFast encoding rule differs for {name}")
        decoded = tuple(packet._decode_slot(word, slot) + (pc if slot.kind == "sym" else 0)
                        for slot in row.slots)
        if decoded != operands or producer.encode(name, operands, pc) != word:
            raise packet.PacketPackageError(f"{pc:#x}: HoldFast operands differ for {name}")
    return len(sites)


def _compare_tables(local: bytes, table: Path, rx: bytes, base: int) -> int:
    raw = package_artifacts._ordinary_file(table)
    if package_artifacts.digest(raw) != holdfast_q25ba._DIALECT_SHA256:
        raise packet.PacketPackageError("HoldFast encoding table differs from packet qualification")
    # The shared loader accepts paths. Parse precisely the bytes hashed for the receipt.
    with tempfile.TemporaryDirectory() as temporary:
        snapshot = Path(temporary) / "table.json"
        snapshot.write_bytes(local)
        if dialect.load(snapshot) != dialect.ISA:
            raise packet.PacketPackageError("FreeHold encoding table differs from the active assembler")
        snapshot.write_bytes(raw)
        producer = dialect.load(snapshot)
    return _compare_words(rx, base, producer)


def _matched_words(
    receipt: Mapping[str, Any], handoff: Mapping[str, Any], history: Mapping[str, Any],
    local: bytes, encoding_table: Path | None, rx: bytes | None,
) -> int:
    """Check the retained extent in every history and replay the words when both inputs are available."""
    if (handoff["git_revision"] != receipt["producer_revision"]
            or history["producer_revision"] != receipt["producer_revision"]
            or history["component_assembly_sha256"] != receipt["component_assembly_sha256"]
            or history["source_closure_sha256"] != package_artifacts.digest(
                holdfast_packet_history._canonical(handoff["source_closure"]))):
        raise ValueError("protected history differs from the packet inputs")
    size = receipt["rx_bytes"]
    if (receipt["rx_sha256"] != holdfast_packet_history._COMPONENT
            or type(size) is not int or size <= 0 or size % 4):
        raise ValueError("packet RX differs from the reviewed component")
    cases = history["cases"]
    if sorted(cases) != sorted(holdfast_packet_history.ALL_CASES):
        raise ValueError("incomplete protected history cases")
    for name, case in cases.items():
        count, guard = case["scalar_words"], case["guard_pc"]
        if (type(count) is not int or type(guard) is not int or guard < asm.TEXT_BASE
                or asm.TEXT_BASE + 4 * count - guard != size):
            raise ValueError(f"{name} protected history differs from the packet RX extent")
    if rx is None and encoding_table is None:
        return size // 4
    if (rx is None or encoding_table is None or len(rx) != size
            or package_artifacts.digest(rx) != receipt["rx_sha256"]):
        raise ValueError("live comparison requires the table and exact packet RX")
    matched = _compare_tables(local, encoding_table, rx, receipt["checked_code_bases"][0])
    if matched * 4 != size:
        raise ValueError("incomplete packet encoding comparison")
    return matched


def projection(
    root: Path, receipt: Mapping[str, Any], handoff: Mapping[str, Any],
    qualification: Mapping[str, Any], history: Mapping[str, Any], *,
    encoding_table: Path | None = None, rx: bytes | None = None,
) -> dict[str, object]:
    """Bind a live comparison or reconstruct its metadata from the reviewed development histories."""
    try:
        holdfast_q25ba.validate_packet_inputs(handoff, qualification)
        local = package_artifacts._ordinary_file(root / dialect.TABLE_PATH)
        matched = _matched_words(receipt, handoff, history, local, encoding_table, rx)
        return {
            "scope": "development-protected-packet-rx",
            "holdfast_table_sha256": holdfast_q25ba._DIALECT_SHA256,
            "freehold_table_sha256": package_artifacts.digest(local),
            "rx_sha256": receipt["rx_sha256"],
            "matched_words": matched,
        }
    except (KeyError, IndexError, TypeError, AttributeError, ValueError, dialect.AsmError) as error:
        raise packet.PacketPackageError(f"packet encoding comparison: {error}") from error
