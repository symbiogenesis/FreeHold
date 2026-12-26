# SPDX-License-Identifier: Apache-2.0
"""Assemble and validate the six-member physical M8a roster image candidate (`M7.1d-ii-b`).

Binds the six main-die image members (`mmode-firmware`, `kernel`, `supervisor`,
`crypto-core`, `storage`, `copy-service`) into a single non-overlapping purecap ELF
with W^X segment flags, read-only `.handler_graph` and `.manifest` loads checked
against [tools/composer/generated](../../tools/composer/generated/), an aligned
writable `tohost` symbol, and independent role-authority grant verification.

Keeps `production_admission: false` until qualified producers, real installed
storage/crypto wiring, and production admission proofs close.
"""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from vos import image, supervisor
from vos.receipts import digest_bytes
from vos.supervisor_manifest import manifest_bytes

ROSTER_MEMBERS: Final[tuple[str, ...]] = (
    "mmode-firmware",
    "kernel",
    "supervisor",
    "crypto-core",
    "storage",
    "copy-service",
)

# Closed role-authority grant policy per member.
REQUIRED_PERMISSIONS: Final[dict[str, frozenset[str]]] = {
    "mmode-firmware": frozenset({"boot_root", "kernel_entry"}),
    "kernel": frozenset({"asr", "timer", "revocation_bitmap", "partition_roots"}),
    "supervisor": frozenset({"manifest_ro", "lifecycle_req", "lifecycle_ack_ro"}),
    "crypto-core": frozenset({"volume_keys", "crypto_stack"}),
    "storage": frozenset({"block_pio", "crypto_call_sentry"}),
    "copy-service": frozenset({"copy_ring", "notify_sentry"}),
}

FORBIDDEN_PERMISSIONS: Final[dict[str, frozenset[str]]] = {
    "mmode-firmware": frozenset({"volume_keys", "copy_ring"}),
    "kernel": frozenset({"volume_keys"}),
    "supervisor": frozenset({"asr", "volume_keys", "block_pio", "manifest_rw"}),
    "crypto-core": frozenset({"asr", "block_pio", "copy_ring", "manifest_rw"}),
    "storage": frozenset({"asr", "volume_keys", "manifest_rw"}),
    "copy-service": frozenset({"asr", "volume_keys", "block_pio", "manifest_rw"}),
}


class RosterImageError(ValueError):
    """Raised when the physical roster ELF or authority policy violates constraints."""


@dataclass(frozen=True)
class MemberSpec:
    member: str
    text_base: int
    text: bytes
    grants: frozenset[str]
    memory_class: int = 0


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_grants(grant_map: dict[str, frozenset[str]]) -> dict[str, list[str]]:
    """Independently enforce required and forbidden role authorities across all six members."""
    if set(grant_map) != set(ROSTER_MEMBERS):
        missing = sorted(set(ROSTER_MEMBERS) - set(grant_map))
        extra = sorted(set(grant_map) - set(ROSTER_MEMBERS))
        raise RosterImageError(f"grant map mismatch: missing={missing} extra={extra}")
    checked: dict[str, list[str]] = {}
    for member in ROSTER_MEMBERS:
        grants = grant_map[member]
        missing = sorted(REQUIRED_PERMISSIONS[member] - grants)
        if missing:
            raise RosterImageError(f"{member}: missing required grant(s): {missing}")
        forbidden = sorted(FORBIDDEN_PERMISSIONS[member] & grants)
        if forbidden:
            raise RosterImageError(f"{member}: forbidden excess grant(s): {forbidden}")
        checked[member] = sorted(grants)
    return checked


def load_checked_tables(root: Path) -> tuple[bytes, bytes, dict[str, str]]:
    """Load canonical read-only `.manifest` and `.handler_graph` bytes from `tools/composer/generated`."""
    snapshot = supervisor.checked_manifest(root)
    manifest_raw = manifest_bytes(json.loads(snapshot["manifest.json"])["payload"])
    # Pad manifest load to 512 bytes with zeros matching supervisor_image.py.
    if len(manifest_raw) > 512:
        raise RosterImageError("supervisor manifest exceeds 512-byte reservation")
    manifest_padded = manifest_raw.ljust(512, b"\x00")
    graph_path = root / "tools/composer/generated/graph-input.json"
    graph_raw = graph_path.read_bytes()
    return manifest_padded, graph_raw, {
        "manifest_json_sha256": _sha256(snapshot["manifest.json"]),
        "manifest_bin_sha256": _sha256(manifest_padded),
        "graph_input_sha256": _sha256(graph_raw),
    }


def assemble_roster_elf(
    root: Path,
    members: tuple[MemberSpec, ...],
    *,
    manifest_base: int = 0x80200000,
    graph_base: int = 0x80210000,
    tohost_base: int = 0x80240000,
) -> tuple[bytes, dict[str, Any]]:
    """Compose and immediately validate the six-member physical ELF image."""
    if tuple(m.member for m in members) != ROSTER_MEMBERS:
        raise RosterImageError(f"members must follow exact rank order {ROSTER_MEMBERS}")
    grants = verify_grants({m.member: m.grants for m in members})
    manifest_bin, graph_bin, table_digests = load_checked_tables(root)

    sections: list[image.FixedSection] = []
    symbols: dict[str, tuple[str, int]] = {}
    for spec in members:
        if not spec.text or spec.text_base % 4 != 0:
            raise RosterImageError(f"{spec.member}: text must be nonempty and 4-byte aligned")
        sec_name = f".text.{spec.member}"
        sections.append(image.FixedSection(sec_name, spec.text_base, spec.text, executable=True))
        symbols[f"{spec.member}._start"] = (sec_name, spec.text_base)

    sections.append(image.FixedSection(".manifest", manifest_base, manifest_bin, writable=False, executable=False))
    sections.append(image.FixedSection(".handler_graph", graph_base, graph_bin, writable=False, executable=False))
    sections.append(image.FixedSection(".tohost", tohost_base, b"\x00" * 8, writable=True, executable=False))
    symbols["tohost"] = (".tohost", tohost_base)

    blob = image.elf_bytes(sections, symbols, members[0].text_base)
    report = validate_roster_elf(
        blob,
        expected_entry=members[0].text_base,
        expected_manifest=manifest_bin,
        manifest_base=manifest_base,
        expected_graph=graph_bin,
        graph_base=graph_base,
        tohost_base=tohost_base,
        grants=grants,
        table_digests=table_digests,
    )
    return blob, report


def validate_roster_elf(
    blob: bytes,
    *,
    expected_entry: int,
    expected_manifest: bytes,
    manifest_base: int,
    expected_graph: bytes,
    graph_base: int,
    tohost_base: int,
    grants: dict[str, list[str]],
    table_digests: dict[str, str],
) -> dict[str, Any]:
    """Verify W^X, non-overlap, entry, exact read-only `.manifest` and `.handler_graph` loads."""
    try:
        loads = image.read_fixed_loads(blob, allow_empty_loads=True)
    except ValueError as error:
        raise RosterImageError(str(error)) from error
    if loads.entry != expected_entry:
        raise RosterImageError(f"ELF entry {loads.entry:#x} != expected {expected_entry:#x}")

    spans: list[tuple[int, int]] = []
    for seg in loads.segments:
        if (seg.flags & image.PF_W) and (seg.flags & image.PF_X):
            raise RosterImageError(f"W^X violation: RWX segment at {seg.address:#x}")
        start, end = seg.address, seg.address + len(seg.data)
        for p_start, p_end in spans:
            if start < p_end and p_start < end:
                raise RosterImageError(f"overlapping physical load segments at {start:#x}..{end:#x}")
        spans.append((start, end))

    manifest_sec = image.read_only_section(blob, ".manifest")
    if manifest_sec.addr != manifest_base or bytes(manifest_sec.data) != expected_manifest:
        raise RosterImageError(".manifest section differs from checked projection")
    graph_sec = image.read_only_section(blob, ".handler_graph")
    if graph_sec.addr != graph_base or bytes(graph_sec.data) != expected_graph:
        raise RosterImageError(".handler_graph section differs from checked graph input")

    # Verify read-only non-executable physical flags on both metadata loads.
    for name, addr, data in ((".manifest", manifest_base, expected_manifest),
                             (".handler_graph", graph_base, expected_graph)):
        matched = [s for s in loads.segments if s.address == addr and s.data == data]
        if len(matched) != 1 or matched[0].flags != image.PF_R:
            raise RosterImageError(f"{name} physical load must be read-only and non-executable")

    if tohost_base % 8 != 0:
        raise RosterImageError("tohost must be 8-byte aligned")
    tohost_segs = [s for s in loads.segments if s.address <= tohost_base and tohost_base + 8 <= s.address + len(s.data)]
    if len(tohost_segs) != 1 or tohost_segs[0].flags != (image.PF_R | image.PF_W):
        raise RosterImageError("tohost must reside in one writable non-executable load")

    return {
        "schema_version": 1,
        "scope": "six-member-physical-roster-candidate",
        "production_admission": False,
        "final_target_acceptance": False,
        "image_sha256": digest_bytes(blob),
        "entry": expected_entry,
        "segments": len(loads.segments),
        "manifest_base": manifest_base,
        "graph_base": graph_base,
        "tohost_base": tohost_base,
        "tables": table_digests,
        "grants": grants,
    }
