# SPDX-License-Identifier: Apache-2.0
"""Rebuild the [installed development roster](../composer/README.md#single-image-scalar-replay)
against both pinned boot wrappers, without inheriting a current execution verdict.
"""

import gzip
import json
import tempfile
from pathlib import Path
from typing import Any, Final

from vos import (
    authenticated_kernel_boot as handoff,
)
from vos import (
    compiler_provenance,
    composer,
    composition_copy,
    composition_copy_member,
    composition_copy_probe,
    composition_roster_image,
    copy_service,
    image,
    receipts,
    roster_signature,
    roster_target,
    roster_wiring,
    storage_resident_join,
)
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes

_CAPTURE: Final = "docs/implementation/retained-evidence/m71-single-image-20261227"
_CAPTURE_MANIFEST: Final = "2dfb4d463fbb38f94fc8c656c2057fd659639c46fb5b3f6f427b58d68b84b289"
_TARGET: Final = "docs/implementation/retained-evidence/m71-target-signature-20261227/target.json"
_TARGET_MANIFEST: Final = "4493106575252714065391ef9219ea7409572ae6ac08558d1fd265ac0f58df10"


def retained(root: Path, inputs: dict[Path, bytes]) -> tuple[dict[str, Any], bytes]:
    """Pin both reports before using any address, digest, compiler or key in them."""
    source = root / _CAPTURE
    manifest = json.loads(composition_copy._capture(inputs, source / "manifest.json", _CAPTURE_MANIFEST),
                          object_pairs_hook=unique_object)

    def member(name: str) -> bytes:
        info = manifest["files"][name]
        data = gzip.decompress(composition_copy._capture(inputs, source / name, info["stored_sha256"]))
        if len(data) != info["bytes"] or digest_bytes(data) != info["sha256"]:
            raise ValueError(f"invalid retained roster member {name}")
        return data

    raw = member("report.json.gz")
    report = json.loads(raw, object_pairs_hook=unique_object)
    verified, _ = composition_copy._retained_report(root, inputs, _TARGET, _TARGET_MANIFEST)
    captured = member("roster.elf.gz")
    profile = member("profile.json.gz")
    payload = bytes(image.read_only_section(captured, ".boot_snapshot").data)
    layout = handoff._decode(payload)
    roster_signature._check_payload(report, payload, layout)
    if (report["capture_replayed"] is not True or report["htif_exit"] != 0
            or report["expected"]["image_sha256"] != digest_bytes(captured)
            or report["configuration_sha256"] != digest_bytes(profile)
            or report["observations"]["expected"] != report["expected"]
            or any(report[key] != verified[key] for key in ("simulator_sha256", "simulator_build_sha256"))):
        raise ValueError("retained execution binding differs")
    target, ids = roster_signature._target(root, report, captured, payload, layout, profile, digest_bytes(raw))
    if any(verified[key] != value for key, value in ids.items()):
        raise ValueError("target signature campaign used another roster")
    for row, (mode, base, exit_code) in zip(verified["cases"], (
            ("pass", None, 0), ("snapshot", handoff.SNAPSHOT, 91), ("signature", handoff.SIGNATURE, 90)), strict=True):
        variant = target if base is None else handoff._flip_load(target, base)
        if (row["mode"], row["htif_exit"], row["image_sha256"]) != (mode, exit_code, digest_bytes(variant)):
            raise ValueError(f"{mode} wrapper differs from target evidence")
    return report, payload


def compare(reference: bytes, candidate: bytes) -> None:
    """Report a mismatching product even if only the initializer or an unused byte changed."""
    if candidate != reference:
        expected = handoff._decode(reference)
        actual = handoff._decode(candidate)
        for index, section in enumerate(expected.sections):
            if actual.sections[index:index + 1] != (section,):
                raise ValueError(f"installed product differs at {section.name}")
        raise ValueError("installed section population or ELF metadata differs")


def run(root: Path, lane: Path, compiler: Path) -> dict[str, object]:
    """Compare the complete fresh payload against the historical signed snapshot."""
    root = root.resolve()
    inputs: dict[Path, bytes] = {}
    sources = receipts.inputs(root, *roster_target._INPUTS)
    report, reference = retained(root, inputs)
    lock = compiler_provenance.q39_lock(root)
    provenance, files = compiler_provenance.read(compiler, lock)
    if report["compiler"] != provenance or report["compiler_sha256"] != provenance["compiler_sha256"]:
        raise ValueError("expected the capture's qualified compiler")
    policy, graph, tables = composition_roster_image.load_checked_tables(root)
    if any(tables[key] != report["tables"][key] for key in ("manifest_bin_sha256", "graph_sha256")):
        raise ValueError("installed graph or policy differs from current projections")
    member = composition_copy_member._assemble(*composition_copy_member._recover(root, inputs), "upper")
    probe = composition_copy_probe._case(member, copy_service.configuration(root), guard=False)
    lane.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="roster-rebuild-", dir=lane) as temporary:
        work = Path(temporary)
        storage = storage_resident_join._build(root, work / "storage", compiler, lock=lock,
                                               base=roster_target._STORAGE_BASE, successor=probe.loads.entry,
                                               tohost=probe.tohost)
        if (storage.compiler_sha256 != member.details["compiler_sha256"]
                or storage.compiler_sha256 != provenance["compiler_sha256"]
                or storage.source_sha256 != report["storage_source_sha256"]):
            raise ValueError("storage owner or compiler differs from the retained products")
        lifecycle = roster_target._lifecycle(root, work / "lifecycle", compiler, storage.entry, probe.tohost, policy)
        payload, sections, entries = roster_target._payload(lifecycle, storage, probe, member, graph)
        compare(reference, payload)
        storage_grants = roster_wiring.storage_sites(
            sections, tohost=probe.tohost, binding=storage.crypto_entry, symbols=storage.symbols)
        if ({name: pc for pc, name in entries.items()} | {"mmode-firmware": handoff.ENTRY} != report["entries"]
                or probe.tohost != report["tohost"] or lifecycle.bound != report["timer_account"]):
            raise ValueError("reconstructed entry, HTIF or timer account differs")
    composition_copy._stable(inputs)
    if (compiler_provenance.read(compiler, lock) != (provenance, files)
            or receipts.inputs(root, *roster_target._INPUTS) != sources
            or composition_roster_image.load_checked_tables(root) != (policy, graph, tables)):
        raise ValueError("roster rebuild inputs changed")
    return {
        "schema_version": 1, "scope": "retained development image reconstruction",
        "capture_manifest_sha256": _CAPTURE_MANIFEST, "target_manifest_sha256": _TARGET_MANIFEST,
        "compiler_sha256": provenance["compiler_sha256"], "inputs_sha256": digest_bytes(composer.canonical_bytes(sources)),
        "payload_sha256": digest_bytes(payload), "payload_bytes": len(payload),
        "section_count": len(sections), "loaded_bytes": sum(len(s.data) for s in sections),
        "tables": tables, "capture_tables": report["tables"], "entries": report["entries"],
        "kernel_grants": lifecycle.grants, "storage_grants": storage_grants,
        "current_execution": False, "full_roster": False,
        "production_admission": False, "rot_release": False, "final_target_acceptance": False,
    }
