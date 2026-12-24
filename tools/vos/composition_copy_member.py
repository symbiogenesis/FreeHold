# SPDX-License-Identifier: Apache-2.0
"""Place the [protected copy product](../composer/README.md#copy-service-roster-entry) in a roster candidate."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

from vos import (
    asm,
    composer,
    composition,
    composition_copy,
    composition_copy_install,
    copy_activation,
    copy_envelope,
    dialect,
    encoding_sites,
    fixed_composition,
    holdfast_packet_caller,
    image,
    memplan,
    python_dependencies,
    source_bindings,
)
from vos.atomic import atomic_path
from vos.composition_copy_activation import _Grant
from vos.receipts import digest_bytes

PRODUCER: Final = "protected-copy-assembly"
_INITIALIZE: Final = copy_activation.CALLS[0]


def _spell(pc: int, op: encoding_sites.Instruction) -> str:
    """Keep every instruction visible to the assembler's site inventory at either base."""
    name, values = op
    parts: list[str] = []
    index = 0
    for kind in dialect.signature(name):
        value = values[index]
        if kind == "reg":
            prefix = "c" if dialect.TABLE[name].slots[index].name.startswith("c") else "x"
            parts.append(f"{prefix}{value}")
        elif kind == "sym":
            parts.append(f".{value - pc:+d}")
        elif kind == "imm":
            parts.append(str(value))
        elif kind == "mem":
            index += 1
            parts.append(f"{value}(c{values[index]})")
        elif kind == "mem0":
            parts.append(f"(c{value})")
        else:
            raise ValueError(f"unsupported copy operand kind {kind} for {name}")
        index += 1
    if index != len(values):
        raise ValueError(f"incomplete copy operand population for {name}")
    return (name + " " + ", ".join(parts)).rstrip()


@dataclass(frozen=True)
class _Member:
    assembly: bytes
    text: bytes
    placement: dict[str, int | str]
    details: dict[str, Any]
    producer: dict[str, Any]


def _recover(root: Path, inputs: dict[Path, bytes]) -> tuple[dict[str, Any], dict[str, Any]]:
    report = composition_copy_install._candidate(root, inputs, {}, switched=True)
    for name in python_dependencies.sources(root, ("tools/vos/composition_copy_member.py",)):
        if root / name not in inputs:
            composition_copy._capture(inputs, root / name)
    snapshots = {path.relative_to(root).as_posix(): digest_bytes(data) for path, data in inputs.items()}
    producer = {"id": PRODUCER, "sources": [{"path": path, "sha256": snapshots[path]} for path in sorted(snapshots)]}
    return report, producer


def _assemble(report: dict[str, Any], producer: dict[str, Any], placement: str | int) -> _Member:
    """Recover the original code and prepend a separately accounted bounded entry."""
    code = bytes.fromhex(report["code"]["hex"])
    offsets = report["public_entry_offsets"]
    labels = {offset: name for name, offset in offsets.items()}
    if (set(offsets) != set(copy_envelope.PUBLIC_ENTRIES) or len(labels) != len(offsets)
            or report["initializer"]["bytes"] or report["rodata"]):
        raise ValueError("copy member requires all public entries and a code-only service")
    sites = encoding_sites.inspect_text(code, 0, {})
    if [op for op, _ in sites.values()] != report["service_words"]["opcodes_by_word"]:
        raise ValueError("copy member decoded opcode population differs from the protected handoff")
    # One no-link jump preserves the caller's sealed return and initialization arguments.
    # The original code keeps its base, trailing guard and all public addresses.
    prefix = max(4, memplan.representable_granule(len(code) + 4))
    lines = [".text", "_start:", f"j {_INITIALIZE}", *(["ebreak"] * (prefix // 4 - 1))]
    for pc, instruction in sites.items():
        if pc in labels:
            lines.append(f"{labels[pc]}:")
        lines.append(_spell(pc, instruction))
    assembly = ("\n".join(lines) + "\n").encode()
    if isinstance(placement, int):
        matches = [name for name, row in report["layouts"].items() if row["service_base"] - prefix == placement]
        if len(matches) != 1:
            raise ValueError("copy member placement lacks a unique qualified service base")
        placement, = matches
    if placement not in report["layouts"]:
        raise ValueError("unknown copy member placement")
    layout = report["layouts"][placement]
    base = layout["service_base"] - prefix
    public = layout["public_abi_addresses"]
    assembler = asm.Assembler(assembly.decode(), "copy-service", text_base=base)
    (text, data), symbols, entry = assembler.assemble()
    expected = {"_start": base, **public}
    if (entry != base or data.data or len(text.data) != prefix + len(code) or text.data[prefix:] != code
            or 4 * len(assembler.sites) != len(text.data)
            or symbols != {name: (".text", address) for name, address in expected.items()}):
        raise ValueError("copy member assembly changed the service, instruction count or entries")
    encoding_sites.inspect_text(bytes(text.data[:prefix]), base, {
        base: ("cjal", (0, public[_INITIALIZE])),
        **{pc: ("ebreak", ()) for pc in range(base + 4, base + prefix, 4)}})
    sentry = _Grant(base, len(text.data), 10, base, holdfast_packet_caller._FORWARD)
    reservation = {"text_base": hex(base), "text_bytes": len(text.data),
                   "data_base": hex(base + len(text.data)), "data_bytes": 8}
    details = {
        "placement": placement, "entry": entry, "initialization": _INITIALIZE,
        "required_start_sentry": sentry.describe(), "entry_bytes": prefix,
        "entry_sha256": digest_bytes(bytes(text.data[:prefix])),
        "code": layout["loads"][-1], "public_abi_addresses": public,
        "service_stack_bytes": report["stack"]["entry_bytes"],
        "handoff": report["handoff"], "protected_replay": report["replay"],
        "compiler_qualification": report["compiler_qualification"],
        "compiler_sha256": report["target_record"]["compiler_provenance"]["compiler_sha256"],
        "source_record_sha256": report["target_record"]["source_record_sha256"],
        "configuration_sha256": report["configuration_sha256"],
        "installed_authority": None, "authenticated_handoff": False,
        "production_admission": False, "final_target_acceptance": False}
    return _Member(assembly, bytes(text.data), reservation, details, producer)


def _slot(root: Path, raw: dict[str, Any]) -> dict[str, Any]:
    member = next(row for row in raw["members"] if row["id"] == "copy-service")
    package = composition._package(root, member)
    if (member["imports"] or package is None or package["sources"] != member["sources"]
            or member["sources"] != source_bindings.references(root, "copy-service-package")
            or member["descriptor"] != composition.reference(root, source_bindings.PACKAGE_FILES["copy-service"])):
        raise ValueError("copy member needs its source-owned descriptor, complete sources and no imports")
    if any("copy-service" in row["imports"].values() and row["id"] != "kernel" for row in raw["members"]):
        raise ValueError("only the kernel may import the copy member entry")
    return member


def export(root: Path, source: str, placement: str, output: str) -> dict[str, object]:
    """Publish a candidate declaration last, leaving every other member with its own producer."""
    root = root.resolve()
    destination = fixed_composition.store_path(root, output)
    raw, original, roster, _ = composition._load(root, source)
    member = _slot(root, raw)
    if (member["producer"] is not None or member["placement"] is not None
            or any(item["id"] == PRODUCER for item in raw["producers"])):
        raise ValueError("copy member producer or placement already selected")
    inputs: dict[Path, bytes] = {}
    selected = _assemble(*_recover(root, inputs), placement)
    if raw["configuration"]["sha256"] != selected.details["configuration_sha256"]:
        raise ValueError("copy member configuration differs from qualified placement")
    raw["producers"].append(selected.producer)
    member.update(producer=PRODUCER, placement=selected.placement, entry="_start")
    composition._placements(root, raw, roster)
    destination.mkdir(parents=True)
    artifact = f"{output}/copy-service.s"
    declaration = f"{output}/composition.json"
    composition_copy._publish_code(root, artifact, selected.assembly, inputs)
    artifact_ref = {"path": artifact, "sha256": digest_bytes(selected.assembly)}
    candidate = composer.canonical_bytes(raw)
    with atomic_path(destination / "composition.json") as pending:
        pending.write_bytes(candidate)
        _, checked, _, _ = composition._load(root, pending.relative_to(root).as_posix())
        if checked["sha256"] != digest_bytes(candidate):
            raise ValueError("pending copy member declaration differs")
        composition._bound(root, original)
        composition._bound(root, artifact_ref)
        composition_copy._stable(inputs)
    return {"source": declaration, "artifact_slot": member["artifact_slot"],
            "artifact": artifact_ref, **selected.details}


def inspect(root: Path, source: str, record: object, outputs: dict[str, bytes], graph: bytes,
            image_ref: dict[str, str]) -> dict[str, object]:
    """Require the complete qualified service in the same physical ELF as all other products."""
    root = root.resolve()
    observation = composition.inspect_installed_assembly(root, source, record, outputs, graph, image_ref)
    checked = cast("dict[str, Any]", record)
    recipe = cast("dict[str, Any]", composition._json(
        composition._path(root, source), checked["binding"]["input"]["sha256"]))
    member = _slot(root, recipe)
    if recipe.get("manifest_base") is None:
        raise ValueError("copy member requires the installed supervisor manifest")
    artifact = checked["artifacts"][member["artifact_slot"]]
    inputs: dict[Path, bytes] = {}
    selected = _assemble(*_recover(root, inputs), int(member["placement"]["text_base"], 16))
    if (member["placement"] != selected.placement or member["producer"] != PRODUCER
            or selected.producer not in checked["binding"]["member_producers"]
            or any(row["id"] != "copy-service" and row["producer"] == PRODUCER for row in recipe["members"])
            or recipe["configuration"]["sha256"] != selected.details["configuration_sha256"]):
        raise ValueError("copy member placement, configuration or producer differs from the protected product")
    if artifact["sha256"] != digest_bytes(selected.assembly):
        raise ValueError("copy member artifact differs from the reconstructed assembly")
    blob = composition_copy._capture(inputs, composition._path(root, image_ref["path"]), image_ref["sha256"])
    entry = selected.details["entry"]
    loads = image.read_fixed_loads(blob, allow_empty_loads=True)
    segment = next(load for load in loads.segments if load.address == entry)
    if segment.data != selected.text:
        raise ValueError("copy member physical text differs from the complete executable")
    composition_copy._production_copy_symbols(blob, segment, {
        "_start": entry, **selected.details["public_abi_addresses"]}, closed=True)
    composition.validate_build_record(root, source, record, outputs, graph, image_ref)
    composition_copy._stable(inputs)
    return {**observation, "kind": "installed-copy-observation", "copy": selected.details}
