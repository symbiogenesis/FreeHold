# SPDX-License-Identifier: Apache-2.0
"""Assemble and validate the six-member physical M8a roster image candidate (`M7.1d-ii-b`).

Binds the six main-die image members (`mmode-firmware`, `kernel`, `supervisor`,
`crypto-core`, `storage`, `copy-service`) into a single non-overlapping purecap ELF
with W^X segment flags, the canonical graph and immutable supervisor policy
from the [projections](../../tools/composer/generated/), an aligned writable
`tohost` symbol and a closed set of declared grants. Runtime authorities
require separate observation.

Keeps `production_admission: false` until qualified producers, real installed
storage/crypto wiring, and production admission proofs close.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from vos import boot, composer, composition, image, supervisor_manifest
from vos.receipts import digest_bytes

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

class RosterImageError(ValueError):
    """Raised when the physical roster ELF or authority policy violates constraints."""


@dataclass(frozen=True)
class MemberSpec:
    member: str
    text_base: int
    text: bytes
    grants: frozenset[str]
    memory_class: int = 0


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
        forbidden = sorted(grants - REQUIRED_PERMISSIONS[member])
        if forbidden:
            raise RosterImageError(f"{member}: forbidden excess grant(s): {forbidden}")
        checked[member] = sorted(grants)
    return checked


def load_checked_tables(root: Path) -> tuple[bytes, bytes, dict[str, str]]:
    """Install the computed graph and policy after checking the published inputs."""
    snapshot = composition.projections(root)
    for name, data in snapshot.items():
        if (root / composition.GENERATED / name).read_bytes() != data:
            raise RosterImageError(f"stale roster projection: {name}")
    roster = boot.load_roster(root, boot.CONTRACT)
    if tuple(m.id for m in roster.image_members()) != ROSTER_MEMBERS:
        raise RosterImageError("image ranks disagree with the boot roster")
    policy = supervisor_manifest.slot_bytes(json.loads(snapshot["manifest.json"])["payload"])
    document = json.loads(snapshot["graph-input.json"])["payload"]["document"]
    graph = composer.graph_bytes(composer.parse_document(document))
    return policy, graph, {
        "manifest_json_sha256": digest_bytes(snapshot["manifest.json"]),
        "manifest_bin_sha256": digest_bytes(policy),
        "graph_input_sha256": digest_bytes(snapshot["graph-input.json"]),
        "graph_sha256": digest_bytes(graph),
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
    manifest_bin, graph_bin, _ = load_checked_tables(root)

    sections: list[image.FixedSection] = []
    symbols: dict[str, tuple[str, int]] = {}
    for spec in members:
        sec_name = f".text.{spec.member}"
        sections.append(image.FixedSection(sec_name, spec.text_base, spec.text, executable=True))
        symbols[f"{spec.member}._start"] = (sec_name, spec.text_base)

    sections.append(image.FixedSection(supervisor_manifest.SECTION, manifest_base, manifest_bin))
    sections.append(image.FixedSection(".handler_graph", graph_base, graph_bin, writable=False, executable=False))
    sections.append(image.FixedSection(".tohost", tohost_base, b"\x00" * 8, writable=True, executable=False))
    symbols["tohost"] = (".tohost", tohost_base)
    symbols[supervisor_manifest.SYMBOL] = (supervisor_manifest.SECTION, manifest_base)
    if not members:
        raise RosterImageError("missing roster members")

    blob = image.elf_bytes(sections, symbols, members[0].text_base)
    report = validate_roster_elf(
        blob,
        root=root,
        members=members,
        manifest_base=manifest_base,
        graph_base=graph_base,
        tohost_base=tohost_base,
    )
    return blob, report


def validate_roster_elf(
    blob: bytes,
    *,
    root: Path,
    members: tuple[MemberSpec, ...],
    manifest_base: int = 0x80200000,
    graph_base: int = 0x80210000,
    tohost_base: int = 0x80240000,
) -> dict[str, Any]:
    """Check an existing candidate against independently supplied producer bytes."""
    try:
        loads = image.read_fixed_loads(blob)
    except ValueError as error:
        raise RosterImageError(str(error)) from error
    if tuple(m.member for m in members) != ROSTER_MEMBERS:
        raise RosterImageError(f"members must follow exact rank order {ROSTER_MEMBERS}")
    if loads.entry != members[0].text_base:
        raise RosterImageError("ELF entry differs from the initial firmware")
    grants = verify_grants({m.member: m.grants for m in members})
    policy, graph, table_digests = load_checked_tables(root)
    if tohost_base % 8 or manifest_base % supervisor_manifest.SLOT:
        raise RosterImageError("unaligned tohost or manifest")
    expected = [
        image.LoadSegment(manifest_base, image.PF_R, policy),
        image.LoadSegment(graph_base, image.PF_R, graph),
        image.LoadSegment(tohost_base, image.PF_R | image.PF_W, bytes(8)),
    ]
    bindings = [
        ("tohost", ".tohost", tohost_base, image.SHF_ALLOC | image.SHF_WRITE),
        (supervisor_manifest.SYMBOL, supervisor_manifest.SECTION, manifest_base, image.SHF_ALLOC),
    ]
    for m in members:
        if not m.text or len(m.text) % 4 or m.text_base % 4:
            raise RosterImageError(f"{m.member}: text must be nonempty and 4-byte aligned")
        expected.append(image.LoadSegment(m.text_base, image.PF_R | image.PF_X, m.text))
        bindings.append((f"{m.member}._start", f".text.{m.member}", m.text_base,
                         image.SHF_ALLOC | image.SHF_EXECINSTR))
    if loads.segments != tuple(sorted(expected, key=lambda s: s.address)):
        raise RosterImageError("physical load population, bytes or permissions differ")
    try:
        composition._verify_installed_symbols(blob, loads, bindings)
        section = image.read_only_section(blob, ".handler_graph")
        if section.addr != graph_base or section.data != graph:
            raise RosterImageError("installed graph differs from computed graph")
    except ValueError as error:
        raise RosterImageError(str(error)) from error

    return {
        "schema_version": 1,
        "scope": "six-member-physical-roster-candidate",
        "full_roster": False,
        "production_admission": False,
        "final_target_acceptance": False,
        "image_sha256": digest_bytes(blob),
        "entry": loads.entry,
        "member_sha256": {m.member: digest_bytes(m.text) for m in members},
        "segments": len(loads.segments),
        "manifest_base": manifest_base,
        "graph_base": graph_base,
        "tohost_base": tohost_base,
        "tables": table_digests,
        "grants": grants,
    }
