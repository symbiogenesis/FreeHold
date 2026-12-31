# SPDX-License-Identifier: Apache-2.0
"""Rebuild the [installed development roster](../composer/README.md#single-image-scalar-replay)
against both pinned boot wrappers, without inheriting a current execution verdict.
"""

import gzip
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from vos import authenticated_kernel_boot as handoff
from vos import (
    boot_chain,
    boot_crypto_target,
    compiler_provenance,
    composer,
    composition_copy,
    composition_copy_member,
    composition_copy_probe,
    composition_roster_image,
    copy_service,
    image,
    receipts,
    roster_bootstrap,
    roster_copy,
    roster_inventory,
    roster_kernel,
    roster_policy,
    roster_signature,
    roster_storage,
    roster_supervisor,
    roster_target,
    roster_wiring,
    storage_resident_join,
)
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes

_CAPTURE: Final = "docs/implementation/retained-evidence/m71-single-image-20261230"
_CAPTURE_MANIFEST: Final = "0fb7f67f5fcc08f896f4a0d6e53c954ad8359d4602dbe43ca053f35308ea052b"
_TARGET: Final = "docs/implementation/retained-evidence/m71-target-signature-20261230/target.json"
_TARGET_MANIFEST: Final = "337c09542129f6df48f91c9d33aa63c2fa4b8e0db7b6ef7255b55cdb04668d99"


@dataclass(frozen=True)
class Replay:
    report: dict[str, Any]
    payload: bytes
    layout: handoff._Payload
    storage_grants: list[dict[str, int | str]]
    traced: bytes
    target: bytes

    def bootstrap(self, root: Path) -> dict[str, Any]:
        _, streams = boot_crypto_target.staged(root)
        return roster_bootstrap.inspect(self.report, self.layout, self.payload, self.traced,
                                        self.target, streams[boot_chain.MLDSA])


def _replay(root: Path, inputs: dict[Path, bytes]) -> Replay:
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
    storage_grants = roster_signature._check_payload(report, payload, layout)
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
    return Replay(report, payload, layout, storage_grants, captured, target)


def _retained(root: Path, inputs: dict[Path, bytes]) -> tuple[dict[str, Any], bytes, handoff._Payload,
                                                           list[dict[str, int | str]]]:
    replay = _replay(root, inputs)
    return replay.report, replay.payload, replay.layout, replay.storage_grants


def retained(root: Path, inputs: dict[Path, bytes]) -> tuple[dict[str, Any], bytes]:
    report, payload, _, _ = _retained(root, inputs)
    return report, payload


def export_storage(root: Path) -> dict[str, Any]:
    """Reuse the pinned execution and switcher inspection for both storage instances."""
    root = root.resolve()
    inputs: dict[Path, bytes] = {}
    report, payload, layout, grants = _retained(root, inputs)
    result = roster_storage.inspect(root, inputs, report, layout, grants)
    composition_copy._stable(inputs)
    return {"schema_version": 1, "scope": "storage and crypto in the signed scalar development image",
            "capture_manifest_sha256": _CAPTURE_MANIFEST, "target_manifest_sha256": _TARGET_MANIFEST,
            "payload_sha256": digest_bytes(payload), "image_sha256": report["expected"]["image_sha256"],
            "profile_sha256": report["configuration_sha256"], "compiler": report["compiler"],
            "tables": report["tables"], "current_execution": False, "full_roster": False,
            "production_admission": False, "rot_release": False, "final_target_acceptance": False, **result}


def compare(reference: bytes, candidate: bytes) -> None:
    """Report a mismatching product even if only the initializer or an unused byte changed."""
    if candidate != reference:
        expected = handoff._decode(reference)
        actual = handoff._decode(candidate)
        for index, section in enumerate(expected.sections):
            if actual.sections[index:index + 1] != (section,):
                raise ValueError(f"installed product differs at {section.name}")
        raise ValueError("installed section population or ELF metadata differs")


def _installed_copy(payload: bytes, capture: dict[str, Any], qualified: dict[str, Any],
                    member: composition_copy_member._Member, probe: composition_copy_probe._Case,
                    config: copy_service.Config, projections: tuple[bytes, bytes, dict[str, str]]) -> dict[str, Any]:
    """Join the complete member and both sides of its activation to the signed payload."""
    layout = handoff._decode(payload)
    target = qualified["target_record"]
    details = member.details
    sections = {s.name: (s, offset) for s, offset in zip(layout.sections, layout.offsets, strict=True)}
    if (digest_bytes(payload) != capture["installation"]["payload_sha256"]
            or layout.tohost != probe.tohost or layout.symbols["tohost"][0] != ".copy.data"
            or capture["compiler"] != target["compiler_provenance"]
            or capture["compiler_sha256"] != details["compiler_sha256"]):
        raise ValueError("copy payload, compiler or HTIF differs")
    policy, graph, tables = projections
    if (layout.manifest.data != policy or sections[".handler_graph"][0].data != graph
            or any(tables[k] != capture["tables"][k] for k in ("graph_sha256", "manifest_bin_sha256"))):
        raise ValueError("copy installation uses another graph or policy")
    sources = {row["path"]: row["sha256"] for row in capture["copy_sources"]["sources"]}
    if (capture["copy_sources"]["id"] != member.producer["id"]
            or len(sources) != len(capture["copy_sources"]["sources"])
            or any(sources.get(name) != sha for name, sha in qualified["source_record"]["sources"].items()
                   if name.startswith("components/copy-service/") or name == "interfaces/ring-reference.json")):
        raise ValueError("installed copy source or ring declaration differs")
    bindings = {}
    names = (".copy.switcher", ".copy.data", ".copy.client", ".text.copy-service")
    for name, region in zip(names, probe.loads.segments, strict=True):
        section, offset = sections[name]
        if (section.addr, section.p_flags, section.data) != (region.address, region.flags, region.data):
            raise ValueError(f"copy product differs in {name}")
        bindings[name] = {"payload_offset": offset, "address": section.addr, "bytes": len(section.data),
                          "flags": section.p_flags, "sha256": digest_bytes(section.data)}
    exports = {"_start": details["entry"], **details["public_abi_addresses"]}
    composition_copy._production_copy_symbols(payload, probe.loads.segments[-1], exports, closed=True)
    observed = capture["observations"]["copy"]
    wiring = roster_copy.inspect(layout.sections, exports, layout.tohost, config, observed)
    for row in observed["calls"]:
        displacement = row["stack_displacement_bytes"]
        if type(displacement) is not int or not 0 <= displacement <= details["service_stack_bytes"][row["entry"]]:
            raise ValueError("copy call outside the checked stack bound")
    return {
        "schema_version": 1, "scope": "installed copy-service in the signed scalar development image",
        "capture_manifest_sha256": _CAPTURE_MANIFEST, "target_manifest_sha256": _TARGET_MANIFEST,
        "payload_sha256": digest_bytes(payload), "image_sha256": capture["expected"]["image_sha256"],
        "profile_sha256": capture["configuration_sha256"], "capture_tables": capture["tables"],
        "current_tables": tables, "tohost": layout.tohost, "regions": bindings,
        "text_hex": member.text.hex(), "assembly_sha256": digest_bytes(member.assembly),
        "entries": exports, "entry_prefix_bytes": details["entry_bytes"],
        "member_initializer": qualified["initializer"], "member_rodata": qualified["rodata"],
        "compiler_qualification": qualified["compiler_qualification"], "source_record": qualified["source_record"],
        "target_record": target, "current_preparation": qualified["current_preparation"],
        "captured_producer": capture["copy_sources"], "reconstruction": member.producer,
        "stack_bounds_bytes": details["service_stack_bytes"], "wiring": wiring,
        "installed_copy_structure": capture["installed_copy_structure"],
        "observed_calls": observed["calls"], "current_execution": False, "full_roster": False,
        "production_admission": False, "rot_release": False, "final_target_acceptance": False,
    }


def export_copy(root: Path) -> dict[str, Any]:
    """Recover the installed member without rebuilding or launching the rest of the roster."""
    root = root.resolve()
    inputs: dict[Path, bytes] = {}
    capture, payload = retained(root, inputs)
    qualified, producer = composition_copy_member._recover(root, inputs)
    member = composition_copy_member._assemble(qualified, producer, capture["entries"]["copy-service"])
    config = copy_service.configuration(root)
    probe = composition_copy_probe._case(member, config, guard=False)
    projections = composition_roster_image.load_checked_tables(root)
    record = _installed_copy(payload, capture, qualified, member, probe, config, projections)
    composition_copy._stable(inputs)
    if composition_roster_image.load_checked_tables(root) != projections:
        raise ValueError("copy installation tables changed during export")
    return record


def run(root: Path, lane: Path, compiler: Path, *, export_supervisor: bool = False,
        export_members: bool = False, policy_refusals: Path | None = None,
        build_source: Path | None = None) -> dict[str, object]:
    """Compare the complete fresh payload against the historical signed snapshot."""
    if build_source is not None and policy_refusals is None:
        raise ValueError("--build-source requires --policy-refusals")
    root = root.resolve()
    inputs: dict[Path, bytes] = {}
    sources = receipts.inputs(root, *roster_target._INPUTS)
    replay = _replay(root, inputs)
    report, reference = replay.report, replay.payload
    lock = compiler_provenance.q39_lock(root)
    provenance, files = compiler_provenance.read(compiler, lock)
    if report["compiler"] != provenance or report["compiler_sha256"] != provenance["compiler_sha256"]:
        raise ValueError("expected the capture's qualified compiler")
    policy, graph, tables = projections = composition_roster_image.load_checked_tables(root)
    qualified, producer = composition_copy_member._recover(root, inputs)
    member = composition_copy_member._assemble(qualified, producer, "upper")
    config = copy_service.configuration(root)
    probe = composition_copy_probe._case(member, config, guard=False)
    installed = _installed_copy(reference, report, qualified, member, probe, config, projections)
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
        publisher = roster_supervisor.export(root, payload, report, lifecycle, tables)
        storage_grants = roster_wiring.storage_sites(
            sections, tohost=probe.tohost, binding=storage.crypto_entry, symbols=storage.symbols)
        if ({name: pc for pc, name in entries.items()} | {"mmode-firmware": handoff.ENTRY} != report["entries"]
                or probe.tohost != report["tohost"] or lifecycle.bound != report["timer_account"]):
            raise ValueError("reconstructed entry, HTIF or timer account differs")
        if storage_grants != replay.storage_grants:
            raise ValueError("compiled storage targets differ from installed grants")
        refusals = (roster_policy.run(root, work, policy_refusals, build_source, replay, lifecycle)
                    if policy_refusals is not None else None)
        members = {}
        if export_members:
            kernel = roster_kernel.export(root, lifecycle, report)
            loader = replay.bootstrap(root)
            resident = roster_storage.inspect(root, inputs, report, replay.layout, storage_grants)
            resident["compiled_symbol_comparison"] = True
            inventory = roster_inventory.export(root, replay.layout, report, lifecycle, resident, installed)
            members = {"inventory": inventory, "kernel": kernel, "bootstrap": loader, "storage_and_crypto": resident,
                       "supervisor": publisher, "copy": installed}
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
        "copy_wiring": installed["wiring"], "copy_export_sha256": digest_bytes(composer.canonical_bytes(installed)),
        "supervisor_export_sha256": digest_bytes(composer.canonical_bytes(publisher)),
        **({"policy_refusals": refusals} if refusals is not None else {}),
        **({"supervisor_export": publisher} if export_supervisor else {}),
        **({"member_export": members, "member_export_sha256": digest_bytes(composer.canonical_bytes(members))}
           if export_members else {}),
        "current_execution": False, "full_roster": False,
        "production_admission": False, "rot_release": False, "final_target_acceptance": False,
    }
