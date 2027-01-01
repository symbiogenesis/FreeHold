# SPDX-License-Identifier: Apache-2.0
"""Read-only replay of an active HoldFast development package receipt and its local payload."""

import json
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any, cast

from vos import (
    composition_packet,
    fixed_boot,
    fixed_composition,
    holdfast_handoff_census,
    holdfast_packet_caller,
    holdfast_packet_encoding,
    holdfast_packet_entry,
    holdfast_packet_history,
    holdfast_packet_placement,
    holdfast_pin,
    holdfast_pin_replay,
    package_artifacts,
    trace,
)
from vos.jsonutil import unique_object


def _equal(actual: object, expected: object, field: str) -> None:
    if package_artifacts.canonical(actual) != package_artifacts.canonical(expected):
        raise composition_packet.PacketPackageError(f"packet receipt {field} differs from checked inputs")


def _object(raw: object, field: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise composition_packet.PacketPackageError(f"packet receipt {field} must be an object")
    return raw


def _path(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise composition_packet.PacketPackageError(f"packet receipt {field} must name a path")
    return value


def _reference(blob: bytes) -> dict[str, object]:
    return {"sha256": package_artifacts.digest(blob), "bytes": len(blob)}


def _context(model: str, layout: str, revision: str) -> dict[str, str]:
    sha = package_artifacts.digest
    return {
        "target": sha(b"holdfast-packet-target:" + model.encode("ascii")),
        "specification": sha(f"holdfast-packet-spec:{revision}".encode("ascii")),
        "model": model, "profile": model,
        "decoder": sha(b"verifiedos-scalar-profile-v1"),
        "dictionary": sha(b"holdfast-packet-dictionary-v1"),
        "descriptor": layout,
    }


def _storage(base: int, size: int, artifact: str) -> dict[str, object]:
    return {
        "loaded_bytes_by_memory_class": {
            "FirstClass": {"code": size, "rodata": 0, "initializer": 0},
            "SecondClass": {"code": 0, "rodata": 0, "initializer": 0},
        },
        "package_reservations": {
            composition_packet.PACKAGE_ID: {"artifact": artifact, "base": base, "bytes": size},
        },
    }


def _recipe(context: Mapping[str, str], artifact: str, base: int,
            memory: list[package_artifacts.MemoryRegion]) -> dict[str, object]:
    return {
        "schema_version": 1, "context": context,
        "packages": [{"artifact": artifact, "base": base}],
        "entry": artifact, "memory": [asdict(region) for region in memory],
    }


def _compare_payload(
    root: Path,
    receipt: Mapping[str, Any],
    assembled: Mapping[str, Any],
    *,
    revision: str,
    pin_revision: str,
    report_bytes: bytes,
    component: bytes,
    preprocessed: bytes,
    assembly: bytes,
    configuration: bytes,
    call_layout: bytes,
) -> dict[str, object]:
    """Match the receipt to fresh assembly, the precise declared objects, and an existing ELF."""
    sha = package_artifacts.digest
    report_digest = sha(report_bytes)
    model = sha(configuration)
    layout = composition_packet._call_layout_digest(call_layout)
    rx = assembled["rx"]
    base = assembled["base"]
    size = len(rx)
    context = _context(model, layout, revision)
    manifest = {
        "schema_version": 1,
        "package_id": composition_packet.PACKAGE_ID,
        "context": context,
        "source_closure": _reference(b"holdfast-packet-source-closure:" + preprocessed + assembly),
        "contract": _reference(b"holdfast-packet-contract:" + component + report_bytes),
        "span": size, "alignment": 4,
        "regions": [{"name": "text", "kind": "code", "offset": 0, "alignment": 4,
                     "memory_class": 0, "object": _reference(rx)}],
        "entry": 0,
        "exports": [{"name": composition_packet.EXPORT_NAME, "offset": 0}],
        # These are development bindings, not proof terms or a checker verdict.
        "proofs": {
            "derivation_template": _reference(b"holdfast-packet-derivation-pending:" + report_bytes),
            "correspondence": _reference(b"holdfast-packet-correspondence:" + report_bytes + assembly),
            "hyperproperties": [],
        },
    }
    artifact = sha(package_artifacts.canonical(manifest))
    expected_receipt = {
        "schema": composition_packet.SCHEMA,
        "producer_revision": revision,
        "q25ba_pin_revision": pin_revision,
        "component_assembly_sha256": sha(assembly),
        "protected_report_sha256": report_digest,
        "fixed_package": manifest,
        "fixed_package_sha256": artifact,
        "rx_bytes": size,
        "rx_sha256": sha(rx),
        "scalar_profile": assembled["scalar_profile"],
        "checked_code_bases": assembled["checked_code_bases"],
        "raw_entry_excluded_from_exports": True,
        "raw_entry_internal_offset": assembled["offsets"][composition_packet.RAW_ENTRY_SYMBOL],
        "production_admission": False,
        "installed_wiring": "pending-import-sentry-and-caller-derivation",
    }
    _equal({key: value for key, value in receipt.items() if key != "composed_image"},
           expected_receipt, "package")
    composed = _object(receipt.get("composed_image"), "composed_image")
    image_record = _object(composed.get("image"), "image")
    image_path = _path(image_record.get("path"), "image.path")
    recipe_path = _path(composed.get("recipe"), "recipe")
    store = _path(composed.get("store"), "store")

    # Both the CAS and the image are read once through the fixed-package owner,
    # which checks the loaded bytes and rechecks its snapshots before returning.
    memory = fixed_boot._memory(configuration)
    recipe = _recipe(context, artifact, base, memory)

    def check_members(placements: tuple[package_artifacts.Placement, ...]) -> None:
        if len(placements) != 1:
            raise composition_packet.PacketPackageError("packet receipt requires one fixed package")
        placement = placements[0]
        _equal(placement.artifact.document(), manifest, "CAS manifest")
        _equal(placement.binding(), {
            "package_id": composition_packet.PACKAGE_ID, "artifact": artifact,
            "base": base, "span": size, "entry": base,
            "exports": {composition_packet.EXPORT_NAME: base},
        }, "placement")
        if len(placement.sections) != 1 or placement.sections[0].data != rx:
            raise composition_packet.PacketPackageError("packet receipt composed RX differs from checked assembly")
        package_artifacts.validate_memory(placements, memory)
        composition_packet.verify_composed_elf(placement, image_record.get("sha256"))

    verified = fixed_composition.validate(root, recipe_path, store, image_path, check_members=check_members)
    _equal(verified["recipe_sha256"], sha(package_artifacts.canonical(recipe)), "recipe")
    expected_composed = {
        "artifact": artifact, "image": verified["image"],
        "recipe": recipe_path, "recipe_sha256": verified["recipe_sha256"], "store": store,
        "static_storage": _storage(base, size, artifact),
    }
    _equal(composed, expected_composed, "composed image")
    return {
        "scope": "active-holdfast-development-packet-package",
        "status": "matched", "pin_revision": pin_revision, "producer_revision": revision,
        "protected_report_sha256": report_digest, "call_layout_sha256": layout,
        "configuration_sha256": model, "rx_bytes": size, "rx_sha256": sha(rx),
        "artifact": artifact, "recipe_sha256": verified["recipe_sha256"],
        "image": verified["image"], "checked_code_bases": assembled["checked_code_bases"],
        "cas_objects": package_artifacts._references(manifest),
        "production_admission": False,
        "installed_wiring": "pending-import-sentry-and-caller-derivation",
    }


def _active_inputs(root: Path) -> tuple[str, str, bytes, dict[str, Any], Path, dict[str, Any]]:
    pin = holdfast_pin.load_pin(root)
    revision, manifest_path, manifest, _, _, _ = holdfast_pin_replay._resolve_baseline_bundle(
        root / holdfast_pin.EVIDENCE_REL, pin, "q25ba")
    verification = holdfast_pin_replay._bundle_member_json(manifest_path.parent, manifest, "handoff-verify.json")
    if verification.get("status") != "matched" or verification.get("git_revision") != revision:
        raise composition_packet.PacketPackageError("active Q25ba verification has the wrong producer identity")
    active_report = holdfast_pin_replay._bundle_member_bytes(manifest_path.parent, manifest, "protected-entry-report.json")
    digest = package_artifacts.digest(active_report)
    protected = _object(verification.get("protected_entry"), "active protected entry")
    _equal(protected.get("report_sha256"), digest, "active protected report")
    replay = holdfast_pin_replay._bundle_member_json(
        manifest_path.parent, manifest, "protected-entry-replay.json")
    return pin["revision"], revision, active_report, replay, manifest_path.parent, manifest


def _bases(receipt: Mapping[str, Any]) -> list[int]:
    bases = receipt.get("checked_code_bases")
    if (not isinstance(bases, list) or len(bases) < 2
            or any(type(base) is not int for base in bases)):
        raise composition_packet.PacketPackageError("packet receipt requires primary and translated placements")
    return cast(list[int], bases)


def _encoding_comparison(
    root: Path, receipt: Mapping[str, Any], q25ba_dir: Path, manifest: Mapping[str, Any], *,
    encoding_table: Path | None = None, rx: bytes | None = None,
) -> dict[str, object]:
    def read(name: str) -> dict[str, Any]:
        raw = holdfast_pin_replay._bundle_member_bytes(q25ba_dir, manifest, name)
        return _object(json.loads(raw, object_pairs_hook=unique_object), name)

    return holdfast_packet_encoding.projection(
        root, receipt, read("verifiedos-handoff.json.gz"), read("qualification.json.gz"),
        read("protected-history.json"), encoding_table=encoding_table, rx=rx,
    )


def _placements(
    directory: Path, manifest: Mapping[str, Any], receipt: Mapping[str, Any], config: Path, *,
    history_dir: Path | None = None, guard_dir: Path | None = None, rx: bytes | None = None, simulator: Path | None = None,
) -> dict[str, object]:
    read = holdfast_pin_replay._bundle_member_bytes
    report = _object(json.loads(read(directory, manifest, "protected-history.json"),
                                object_pairs_hook=unique_object), "protected histories")
    _equal(report["producer_revision"], receipt["producer_revision"], "history producer")
    _equal(report["component_assembly_sha256"], receipt["component_assembly_sha256"], "history assembly")
    logs = {name: read(directory, manifest, f"history-{name}.sail.log.gz")
            for name in holdfast_packet_history.ALL_CASES}
    matrix = None
    if holdfast_handoff_census.requires_packet_storage(report["producer_revision"]):
        audit = _object(json.loads(read(directory, manifest, "packet-entry-audit.json"),
                                   object_pairs_hook=unique_object), "entry audit")
        matrix = _object(audit.get("guard_branches"), "guard branches")
    return holdfast_packet_placement.projection(
        report, logs, _bases(receipt), receipt["rx_bytes"], config, directory=history_dir, rx=rx, simulator=simulator,
        matrix=matrix, guard_dir=guard_dir,
    )


def verify_active(
    root: Path, receipt_path: Path, protected_directory: Path, *, encoding_table: Path | None = None,
    history_dir: Path | None = None, guard_dir: Path | None = None, simulator: Path | None = None,
) -> dict[str, object]:
    """Check an existing composed package against the active pin and local protected replay bytes."""
    pin_revision, revision, active_report, recorded_replay, q25ba_dir, q25ba_manifest = _active_inputs(root)
    digest = package_artifacts.digest(active_report)
    raw = receipt_path.read_bytes()
    receipt = _object(json.loads(raw, object_pairs_hook=unique_object), "receipt")
    _equal(receipt.get("q25ba_pin_revision"), pin_revision, "active pin")
    _equal(receipt.get("producer_revision"), revision, "producer revision")
    _equal(receipt.get("protected_report_sha256"), digest, "protected report")
    if encoding_table is None and holdfast_handoff_census.requires_packet_roundtrip(revision):
        raise composition_packet.PacketPackageError("active packet verification requires --encoding-table")
    if holdfast_handoff_census.requires_packet_handoff(revision) and (history_dir is None or simulator is None):
        raise composition_packet.PacketPackageError("active packet verification requires --history-dir and --simulator")
    if holdfast_handoff_census.requires_packet_storage(revision) != (guard_dir is not None):
        raise composition_packet.PacketPackageError("--guard-dir must accompany exactly the guard branch replays")
    bases = _bases(receipt)
    layout = (root / composition_packet.CALL_LAYOUT_REL).read_bytes()
    replay = holdfast_packet_entry.replay(protected_directory / "report.json", digest, revision, call_layout=layout)
    _equal(replay, recorded_replay, "protected entry replay")
    stream, report = composition_packet.extract_protected_stream(
        protected_directory, expected_revision=revision, report_bytes=active_report)
    configuration_path = root / "model/config/verifiedos.json"
    configuration = configuration_path.read_bytes()
    _equal(package_artifacts.digest(configuration), report["producers"]["configuration"]["sha256"], "configuration")
    assembled = composition_packet.assemble_standalone(
        stream, base=bases[0], check_placements=bases[1:], configuration_path=configuration_path,
        elf_checks=[(protected_directory / f"{case}.elf", detail["guard_pc"])
                    for case, detail in report["cases"].items()],
    )
    native: dict[str, bytes] = {}
    for name, relative, field in (
        ("component", "packet_component.c", "component_sha256"),
        ("preprocessed", "compiler/packet_component.i", "preprocessed_sha256"),
        ("assembly", "compiler/packet_component.s", "component_assembly_sha256"),
    ):
        native[name] = (protected_directory / relative).read_bytes()
        _equal(package_artifacts.digest(native[name]), report[field], name)
    result = _compare_payload(
        root, receipt, assembled, revision=revision, pin_revision=pin_revision, report_bytes=active_report,
        component=native["component"], preprocessed=native["preprocessed"], assembly=native["assembly"],
        configuration=configuration, call_layout=layout,
    )
    result["protected_entry_replay"] = replay
    if encoding_table is not None:
        result["encoding_comparison"] = _encoding_comparison(
            root, receipt, q25ba_dir, q25ba_manifest, encoding_table=encoding_table, rx=assembled["rx"])
    observations = _retained_trace_observations(q25ba_dir, q25ba_manifest, active_report, recorded_replay,
                                                 layout, receipt, rx=assembled["rx"],
                                                 stack_bound=assembled["stack_bound_bytes"])
    result["retired_component"] = observations["retired_component"]
    if history_dir is not None or simulator is not None:
        result["translated_sail"] = _placements(
            q25ba_dir, q25ba_manifest, receipt, configuration_path,
            history_dir=history_dir, guard_dir=guard_dir, rx=assembled["rx"], simulator=simulator,
        )
    result["receipt_sha256"] = package_artifacts.digest(raw)
    if configuration_path.read_bytes() != configuration:
        raise composition_packet.PacketPackageError("packet receipt configuration changed during validation")
    return result


def verify_retained(root: Path, manifest_path: Path, expected_manifest_sha256: str) -> dict[str, object]:
    """Verify package metadata and retained traces. ELF/CAS replay requires native payloads."""
    pin_revision, revision, active_report, recorded_replay, q25ba_dir, q25ba_manifest = _active_inputs(root)
    manifest_path = manifest_path.absolute()
    if (not manifest_path.is_relative_to(root.resolve() / holdfast_pin.EVIDENCE_REL)
            or manifest_path.name != "manifest.json" or manifest_path.resolve() != manifest_path):
        raise composition_packet.PacketPackageError("retained packet manifest must be inside the evidence tree")
    manifest_raw = package_artifacts._ordinary_file(manifest_path)
    _equal(package_artifacts.digest(manifest_raw), expected_manifest_sha256, "retained manifest")
    manifest = _object(json.loads(manifest_raw, object_pairs_hook=unique_object), "retained manifest")
    files = _object(manifest.get("files"), "retained files")
    _equal(sorted(files), [
        "call-layout.json", "packet-package.json", "recipe.json", "verification.json",
    ], "retained population")
    for name, raw_entry in files.items():
        entry = _object(raw_entry, f"retained file {name}")
        _equal(sorted(entry), ["bytes", "encoding", "path", "sha256"], "retained member fields")
        _equal(entry["path"], name, "retained member path")
        _equal(entry["encoding"], "identity", "retained member encoding")
        member = manifest_path.parent / name
        if (member.resolve() != member or not member.is_file() or type(entry["bytes"]) is not int
                or not 0 < entry["bytes"] <= package_artifacts.MANIFEST_LIMIT):
            raise composition_packet.PacketPackageError(f"invalid retained packet member {name}")
        package_artifacts._hash(entry["sha256"])
    read = holdfast_pin_replay._bundle_member_bytes
    receipt_raw = read(manifest_path.parent, manifest, "packet-package.json")
    receipt = _object(json.loads(receipt_raw, object_pairs_hook=unique_object), "retained receipt")
    verification = _object(json.loads(read(manifest_path.parent, manifest, "verification.json"),
                                      object_pairs_hook=unique_object), "retained verification")
    layout = read(manifest_path.parent, manifest, "call-layout.json")
    _equal(package_artifacts.digest(layout),
           package_artifacts.digest((root / composition_packet.CALL_LAYOUT_REL).read_bytes()), "live call layout")
    configuration_path = root / "model/config/verifiedos.json"
    configuration = configuration_path.read_bytes()
    recipe = read(manifest_path.parent, manifest, "recipe.json")
    observations = _retained_trace_observations(q25ba_dir, q25ba_manifest, active_report,
                                                 recorded_replay, layout, receipt)
    comparison = None
    if holdfast_handoff_census.requires_packet_roundtrip(revision) or "encoding_comparison" in verification:
        comparison = _encoding_comparison(root, receipt, q25ba_dir, q25ba_manifest)
    placements = None
    if holdfast_handoff_census.requires_packet_handoff(revision) or "translated_sail" in verification:
        placements = _placements(q25ba_dir, q25ba_manifest, receipt, configuration_path)
    result = _compare_retained_metadata(
        receipt, receipt_raw, verification, recipe, layout, configuration_path, configuration,
        pin_revision, revision, active_report, recorded_replay, expected_manifest_sha256,
        observations["retired_component"], encoding_comparison=comparison, placements=placements)
    return {**result, **observations}


def _component_words(lines: list[str], case: Mapping[str, Any], receipt: Mapping[str, Any],
                     words: dict[int, int], rx: bytes | None) -> dict[str, object]:
    """Relate every retired component instruction to one package-relative word."""
    guard, resume = case["guard_pc"], case["resume_pc"]
    size = receipt.get("rx_bytes")
    if type(size) is not int or size <= 0 or size % 4 or guard + size > package_artifacts.ADDRESS_LIMIT:
        raise composition_packet.PacketPackageError("invalid packet trace RX extent")
    _equal(case["symbols"][composition_packet.RAW_ENTRY_SYMBOL] - guard,
           receipt.get("raw_entry_internal_offset"), "translated raw entry")
    retired: list[tuple[int, int]] = []
    resumed = False
    for group in trace.instruction_groups(trace.iter_commit(lines)):
        _, pc_hex, word_hex = group[0].split()
        pc, word = int(pc_hex, 16), int(word_hex, 16)
        if pc == resume:
            resumed = True
        offset = pc - guard
        if (not retired or resumed) and offset < 0:
            continue
        if resumed or not 0 <= offset < size or offset % 4 or (not retired and offset):
            raise composition_packet.PacketPackageError("retirement outside the protected packet call")
        if words.setdefault(offset, word) != word:
            raise composition_packet.PacketPackageError("conflicting trace words at a packet RX offset")
        if rx is not None and rx[offset:offset + 4] != word.to_bytes(4, "little"):
            raise composition_packet.PacketPackageError("translated trace word differs from actual packet RX")
        retired.append((offset, word))
    if not retired or not resumed:
        raise composition_packet.PacketPackageError("incomplete protected packet call")
    return {
        "development_elf_sha256": case["elf_sha256"], "guard_pc": guard,
        "retired": len(retired), "ordered_words_sha256": package_artifacts.digest(package_artifacts.canonical(retired)),
    }


def _retained_trace_observations(q25ba_dir: Path, q25ba_manifest: Mapping[str, Any], active_report: bytes,
                                 recorded_replay: Mapping[str, Any], layout: bytes,
                                 receipt: Mapping[str, Any], *, rx: bytes | None = None,
                                 stack_bound: int | None = None) -> dict[str, object]:
    """Read both guard and caller observations; trace words alone do not establish ELF identity."""
    report = _object(json.loads(active_report, object_pairs_hook=unique_object), "active report")
    cases = _object(report.get("cases"), "active cases")
    _equal(sorted(cases), ["overlap", "short", "truncated"], "retained entry cases")
    idl = json.loads(layout, object_pairs_hook=unique_object)
    composition_packet._call_layout_digest(layout)
    if rx is not None:
        _equal(package_artifacts.digest(rx), receipt.get("rx_sha256"), "native RX digest")
        _equal(len(rx), receipt.get("rx_bytes"), "native RX length")
    words: dict[int, int] = {}
    projections = {}
    callers = {}
    guards = {}
    for name, raw_case in cases.items():
        case = _object(raw_case, f"{name} case")
        raw = holdfast_pin_replay._bundle_member_bytes(q25ba_dir, q25ba_manifest, f"{name}.sail.log.gz")
        guards[name] = holdfast_packet_entry.observe_retained_case(name, case, raw)
        lines = raw.decode("utf-8").splitlines()
        callers[name] = holdfast_packet_caller.observe(lines, name, case["symbols"], case["result_address"], idl)
        stack = callers[name]["stack"]
        if stack_bound is not None and not stack["peak_bytes"] <= stack_bound <= stack["available_bytes"]:
            raise composition_packet.PacketPackageError(f"{name} packet frame bound disagrees with the caller stack")
        projections[name] = _component_words(lines, case, receipt, words, rx)
    _equal(recorded_replay, {
        "scope": holdfast_packet_entry._SCOPE, "producer_revision": report["producer_revision"],
        "report_sha256": package_artifacts.digest(active_report), "cases": guards,
    }, "retained protected entry trace observations")
    image = _object(_object(receipt.get("composed_image"), "composed image").get("image"), "image")
    return {
        "development_caller_traces": callers, "development_guard_traces": guards,
        "retired_component": {
            "cases": projections, "distinct_offsets": len(words),
            "rx_sha256": package_artifacts._hash(receipt.get("rx_sha256")),
            "call_layout_sha256": package_artifacts.digest(layout),
            "composed_image_sha256": package_artifacts._hash(image.get("sha256")),
        },
    }


def _compare_retained_metadata(
    receipt: Mapping[str, Any], receipt_raw: bytes, verification: Mapping[str, Any],
    recipe: bytes, layout_bytes: bytes, configuration_path: Path, configuration: bytes,
    pin_revision: str, revision: str, active_report: bytes, recorded_replay: Mapping[str, Any],
    manifest_sha256: str, projection: object, *, encoding_comparison: dict[str, object] | None = None,
    placements: dict[str, object] | None = None,
) -> dict[str, object]:
    sha = package_artifacts.digest
    report = _object(json.loads(active_report, object_pairs_hook=unique_object), "active report")
    model = sha(configuration)
    _equal(model, report["producers"]["configuration"]["sha256"], "configuration")
    layout = composition_packet._call_layout_digest(layout_bytes)
    context = _context(model, layout, revision)
    fixed = _object(receipt.get("fixed_package"), "fixed package")
    artifact = sha(package_artifacts.canonical(fixed))
    objects = package_artifacts._manifest_objects(artifact, package_artifacts.canonical(fixed), fixed)
    size = fixed["span"]
    if type(size) is not int or not size or size % 4:
        raise composition_packet.PacketPackageError("retained packet RX extent is not an aligned positive integer")
    rx = receipt.get("rx_sha256")
    bases = _bases(receipt)
    composition_packet._check_first_class_placements(bases, size, configuration_path)
    _equal(fixed, {
        "schema_version": 1, "package_id": composition_packet.PACKAGE_ID, "context": context,
        "source_closure": fixed["source_closure"], "contract": fixed["contract"],
        "span": size, "alignment": 4, "entry": 0,
        "exports": [{"name": composition_packet.EXPORT_NAME, "offset": 0}],
        "regions": [{"name": "text", "kind": "code", "offset": 0, "alignment": 4,
                     "memory_class": 0, "object": {"sha256": rx, "bytes": size}}],
        "proofs": {"derivation_template": fixed["proofs"]["derivation_template"],
                   "correspondence": fixed["proofs"]["correspondence"], "hyperproperties": []},
    }, "retained fixed package")
    symbols = report["cases"]["short"]["symbols"]
    internal = symbols[composition_packet.RAW_ENTRY_SYMBOL] - symbols[composition_packet.CHECKED_ENTRY_SYMBOL]
    if not 0 < internal < size or internal % 4:
        raise composition_packet.PacketPackageError("retained packet raw entry is outside checked RX")
    _equal({key: value for key, value in receipt.items() if key != "composed_image"}, {
        "schema": composition_packet.SCHEMA, "producer_revision": revision,
        "q25ba_pin_revision": pin_revision, "component_assembly_sha256": report["component_assembly_sha256"],
        "protected_report_sha256": sha(active_report), "fixed_package": fixed, "fixed_package_sha256": artifact,
        "rx_bytes": size, "rx_sha256": rx, "checked_code_bases": bases,
        "scalar_profile": {"disallowed_words": 0, "instruction_count": size // 4, "scalar_profile_verified": True},
        "raw_entry_excluded_from_exports": True, "raw_entry_internal_offset": internal,
        "production_admission": False, "installed_wiring": "pending-import-sentry-and-caller-derivation",
    }, "retained package")
    composed = _object(receipt.get("composed_image"), "composed image")
    image = _object(composed.get("image"), "retained image")
    package_artifacts._hash(image.get("sha256"))
    _equal(image, {"path": _path(image.get("path"), "image.path"), "sha256": image["sha256"]}, "image record")
    expected_recipe = package_artifacts.canonical(_recipe(context, artifact, bases[0], fixed_boot._memory(configuration)))
    _equal(sha(recipe), sha(expected_recipe), "retained recipe")
    _equal(composed, {
        "artifact": artifact, "image": image, "recipe": _path(composed.get("recipe"), "recipe"),
        "recipe_sha256": sha(recipe), "store": _path(composed.get("store"), "store"),
        "static_storage": _storage(bases[0], size, artifact),
    }, "retained composed image")
    expected_verification = {
        "scope": "active-holdfast-development-packet-package",
        "status": "matched", "pin_revision": pin_revision, "producer_revision": revision,
        "protected_report_sha256": sha(active_report), "call_layout_sha256": layout,
        "configuration_sha256": model, "rx_bytes": size, "rx_sha256": rx,
        "artifact": artifact, "recipe_sha256": sha(recipe), "image": image,
        "checked_code_bases": bases, "cas_objects": objects, "production_admission": False,
        "installed_wiring": "pending-import-sentry-and-caller-derivation",
        "protected_entry_replay": recorded_replay, "receipt_sha256": sha(receipt_raw),
    }
    # Preserve the selected d52b107 receipt, which predates this projection.
    # A new package for that same revision must include the join too.
    if manifest_sha256 != "5b62fc9045f01dd638a7dc5a67c8efb624e33e60a0fb7fbf0c2a8289217cfe62":
        expected_verification["retired_component"] = projection
    if encoding_comparison is not None:
        expected_verification["encoding_comparison"] = encoding_comparison
    if placements is not None:
        expected_verification["translated_sail"] = placements
    _equal(verification, expected_verification, "retained verification")
    if placements is not None:
        expected_verification["translated_sail_rerun"] = False
    if encoding_comparison is not None:
        expected_verification["encoding_words_replayed"] = False
    return {**expected_verification, "scope": "retained-holdfast-development-package-metadata",
            "manifest_sha256": manifest_sha256, "exact_elf_cas_replayed": False}
