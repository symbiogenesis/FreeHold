# SPDX-License-Identifier: Apache-2.0
"""Reassemble complete retained copy-service products without their callers."""

from collections.abc import Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any, Final, NotRequired, TypedDict

from vos import (
    asm,
    compiler_diff,
    compiler_provenance,
    copy_envelope,
    copy_package,
    dialect,
    fixed_boot,
    fixed_composition,
    image,
    package_artifacts,
    retained_evidence,
)
from vos import composition as production
from vos.atomic import atomic_path
from vos.copy_package_sources import ADAPTERS

RECEIPT: Final = (
    "docs/implementation/retained-evidence/holdfast-q25bb-standalone-assembly-20261125/report.json"
)
MANIFEST_SHA256: Final = "566158ee04d4b70fbd5a54928357a98d1f0945c16da5ffa1f3ba94b5b294d34b"
QUALIFIED_ACTIVATION: Final = (
    "docs/implementation/retained-evidence/m71a-manifest-copy-activation-20261204/report.json"
)
QUALIFIED_ACTIVATION_SHA256: Final = "83e23394eed0b3b9fd2a894d52eb7f93f934e8557dc3f54487e367c3b1420f9d"
COMPILER_QUALIFICATION: Final = (
    "docs/implementation/retained-evidence/q39/validator-repair-qualification-20261203/report.json"
)
COMPILER_QUALIFICATION_SHA256: Final = "11c6b271505f330f6ab3576c557edc8acacf8e8ed222c32b1a9c259f9ef016e9"


@dataclass(frozen=True)
class ComposedImage:
    recipe: str
    store: str
    path: str
    configuration: str | None = None


@dataclass(frozen=True)
class ProductionImage:
    source: str
    build_record: str
    graph: str
    path: str


def _object(path: Path, raw: bytes) -> dict[str, Any]:
    value = production._decode_json(path, raw)
    if not isinstance(value, dict):
        raise production.CompositionError(f"copy development evidence must be an object: {path}")
    return value


def _capture(inputs: dict[Path, bytes], path: Path, expected: str | None = None) -> bytes:
    if path.resolve() != path or not path.is_file():
        raise production.CompositionError(f"copy development input must be an unredirected file: {path}")
    data = path.read_bytes()
    if expected is not None and production.digest(data) != expected:
        raise production.CompositionError(f"copy development input differs from its retained digest: {path}")
    inputs[path] = data
    return data


class _CodeRegion(TypedDict):
    offset: int
    length: int
    permissions: str
    sha256: str
    hex: str


class _Layout(TypedDict):
    comparison_base: NotRequired[int]
    regions: list[_CodeRegion]
    members: NotRequired[dict[str, dict[str, int | str]]]
    public_entry_offsets: dict[str, int]
    checked_code_bases: NotRequired[list[int]]


def _assemble(stream: str, harness: copy_envelope.ElfImage,
              ranges: dict[str, Any], check_placements: Sequence[int] = ()) -> _Layout:
    extents, entries = copy_envelope.validate_member_ranges(harness, ranges)
    ordered = [extents[name] for name in copy_envelope.MEMBER_GROUPS]
    if any(left.end_exclusive != right.start for left, right in pairwise(ordered)):
        raise production.CompositionError("copy development member extents must be contiguous in recipe order")
    start, end = ordered[0].start, ordered[-1].end_exclusive
    assembler = asm.Assembler(stream, "copy-service development export", text_base=start,
                              data_base=harness.data_base)
    (text, data), symbols, _ = assembler.assemble()
    executable = bytes(text.data)
    expected = harness.text[start - harness.text_base:end - harness.text_base]
    if executable != expected or data.data or any(section != ".text" for section, _ in symbols.values()):
        raise production.CompositionError("complete copy development emission differs from retained RX bytes or adds data")
    expected_symbols = {name: (".text", address)
                        for member in ordered for name, address in member.symbols.items()}
    if {name: symbol for name, symbol in symbols.items() if name.startswith("vos_copy_")} != expected_symbols:
        raise production.CompositionError("copy development symbol population differs from the retained emission")
    layout: _Layout = {
        "comparison_base": start,
        "regions": [{"offset": 0, "length": len(executable), "permissions": "rx",
                     "sha256": production.digest(executable), "hex": executable.hex()}],
        "members": {member.label: {"offset": member.start - start, "length": member.size,
                                  "sha256": member.sha256} for member in ordered},
        "public_entry_offsets": {name: address - start for address, name in entries.items()},
    }
    if check_placements:
        layout["checked_code_bases"] = _check_layouts(
            stream, executable, symbols, start, harness.data_base, check_placements)
    return layout


def _check_layouts(stream: str, code: bytes, symbols: dict[str, tuple[str, int]],
                   start: int, data_base: int, check_placements: Sequence[int]) -> list[int]:
    bases = list(check_placements)
    if (any(type(base) is not int or base < 0 or base % 4
            or base + len(code) > package_artifacts.ADDRESS_LIMIT for base in bases)
            or len(set(bases)) != len(bases) or start in bases):
        raise production.CompositionError(
            "copy development placements must be distinct translated 32-bit instruction boundaries "
            "inside the physical address range")
    for base in bases:
        translated = asm.Assembler(stream, "copy-service development placement", text_base=base,
                                   data_base=data_base)
        (placed_text, placed_data), placed_symbols, _ = translated.assemble()
        expected_placement = {name: (section, base + address - start)
                              for name, (section, address) in symbols.items()}
        if placed_text.data != code or placed_data.data or placed_symbols != expected_placement:
            raise production.CompositionError(
                f"copy development placement at {base:#x} changes RX bytes, sections or symbol offsets")
    return bases


def _retained_report(root: Path, inputs: dict[Path, bytes], relative: str,
                     manifest_sha: str) -> tuple[dict[str, Any], dict[str, str]]:
    path = root / relative
    manifest_path = path.with_name("manifest.json")
    manifest = _object(manifest_path, _capture(inputs, manifest_path, manifest_sha))
    reference = manifest["files"][path.name]
    physical, stored, raw = retained_evidence.read_record_snapshot(path)
    digest = production.digest(raw)
    if (reference["path"] != path.name or reference["bytes"] != len(raw)
            or reference["sha256"] != digest):
        raise production.CompositionError(f"copy development report differs from the retained manifest: {path}")
    # Publication guards the actual file while the receipt identifies the original report.
    inputs[physical] = stored
    return _object(path, raw), {"path": relative, "sha256": digest}


def _stable(inputs: dict[Path, bytes]) -> None:
    for path, raw in inputs.items():
        if path.resolve() != path or path.read_bytes() != raw:
            raise production.CompositionError(f"copy development input changed during export: {path}")


def _code_path(root: Path, relative: str, inputs: dict[Path, bytes]) -> Path:
    path = production._path(root, relative)
    if (path == root / "out" or not path.is_relative_to(root / "out")
            or path != (root / relative).absolute()):
        raise production.CompositionError("copy development code object must be an unredirected path under out/")
    if path in inputs or (path.exists() and any(path.samefile(source) for source in inputs)):
        raise production.CompositionError("copy development code object would overwrite an input")
    return path


def _matches_code(path: Path, code: bytes) -> bool:
    if not path.is_file():
        return False
    with path.open("rb") as stream:
        return stream.read(len(code) + 1) == code


def _publish_code(root: Path, output: str, code: bytes, inputs: dict[Path, bytes]) -> None:
    path = _code_path(root, output, inputs)
    path.parent.mkdir(parents=True, exist_ok=True)
    with atomic_path(path) as pending:
        pending.write_bytes(code)
        if not _matches_code(pending, code):
            raise production.CompositionError("pending copy development code object differs from the retained bytes")
        _stable(inputs)
        _code_path(root, output, inputs)


def _static_storage(placements: tuple[package_artifacts.Placement, ...]) -> dict[str, object]:
    loaded = [{"code": 0, "rodata": 0, "initializer": 0} for _ in range(2)]
    reservations = {}
    for placement in placements:
        reservations[placement.artifact.package_id] = {
            "artifact": placement.artifact.identity, "base": placement.base, "bytes": placement.span,
        }
        for section, declared in zip(placement.sections, placement.artifact.document()["regions"], strict=True):
            loaded[declared["memory_class"]][declared["kind"]] += len(section.data)
    return {"loaded_bytes_by_memory_class": dict(zip(("FirstClass", "SecondClass"), loaded, strict=True)),
            "package_reservations": reservations}


def _bind_composed(root: Path, composed: ComposedImage, layout: _Layout,
                   inputs: dict[Path, bytes]) -> dict[str, object]:
    region = layout["regions"][0]
    executable = bytes.fromhex(region["hex"])
    permitted = set(layout.get("checked_code_bases", []))
    if "comparison_base" in layout:
        permitted.add(layout["comparison_base"])
    member: dict[str, object] = {}
    static_storage: dict[str, object] = {}
    configuration = None
    memory = None
    if composed.configuration is not None:
        path = fixed_composition._path(root, composed.configuration)
        snapshot = _capture(inputs, path)
        memory = fixed_boot._memory(snapshot)
        configuration = {"path": composed.configuration, "sha256": production.digest(snapshot)}

    def check_members(placements: tuple[package_artifacts.Placement, ...]) -> None:
        matches = [placement for placement in placements if placement.artifact.package_id == "copy-service"]
        if len(matches) != 1:
            raise production.CompositionError("copy development image requires one named copy-service package")
        placement = matches[0]
        if len(placement.sections) != 1 or not placement.sections[0].executable:
            raise production.CompositionError("composed copy-service load population must be the single retained RX region")
        code, = placement.sections
        if code.data != executable:
            raise production.CompositionError("composed copy-service RX region differs from retained development bytes")
        if code.addr not in permitted:
            raise production.CompositionError("composed copy-service code base lacks a retained placement replay")
        expected = {name: code.addr + offset for name, offset in layout["public_entry_offsets"].items()}
        if dict(placement.exports) != expected:
            raise production.CompositionError("composed copy-service code exports differ from retained public ABI")
        entry = next((name for name, address in expected.items() if address == placement.entry), None)
        if entry is None:
            raise production.CompositionError("composed copy-service entry must be a retained public ABI entry")
        member.update(artifact=placement.artifact.identity, code_base=code.addr, code_bytes=region["length"],
                      code_sha256=region["sha256"], public_abi_addresses=expected,
                      declared_entry={"name": entry, "address": placement.entry})
        if memory is not None:
            package_artifacts.validate_memory(placements, memory)
            declared, = placement.artifact.document()["regions"]
            member.update(code_memory_class=declared["memory_class"],
                          reservation={"base": placement.base, "bytes": placement.span})
            static_storage.update(_static_storage(placements))

    binding = fixed_composition.validate(root, composed.recipe, composed.store, composed.path,
                                         check_members=check_members)
    result = {"recipe": composed.recipe, "recipe_sha256": binding["recipe_sha256"], "image": binding["image"],
              "copy_service": member}
    if configuration is not None:
        result["configuration"] = configuration
        result["static_storage"] = static_storage
    return result


def _production_copy_symbols(blob: bytes, text: image.LoadSegment,
                             expected: dict[str, int], *, closed: bool = False) -> None:
    sections, names, symbols = package_artifacts._elf_symbols(blob)
    matches = [(index, section) for index, section in enumerate(sections[1:], start=1)
               if names.startswith(b".text.copy-service\0", section[0])]
    if len(matches) != 1:
        raise production.CompositionError("copy production image: missing or ambiguous copy-service text section")
    (text_index, section), = matches
    if (section[1] != image.SHT_PROGBITS or section[2] != image.SHF_ALLOC | image.SHF_EXECINSTR
            or section[3] != text.address or section[5] != len(text.data)
            or not blob.startswith(text.data, section[4])):
        raise production.CompositionError("copy production image: copy-service section differs from its physical load")
    if closed:
        allowed = {f"copy-service.{name}".encode() for name in expected}
        if any(name not in allowed for name, _, at, value in symbols
               if at == text_index or name.startswith(b"copy-service.")
               or text.address <= value < text.address + len(text.data)):
            raise production.CompositionError("copy production image: undeclared copy-service symbol")
    for name, address in expected.items():
        label = f"copy-service.{name}".encode()
        definitions = [(info, index, value) for symbol, info, index, value in symbols if symbol == label]
        if len(definitions) != 1:
            raise production.CompositionError(f"copy production image: missing or ambiguous symbol {name}")
        (info, index, value), = definitions
        if info & 15 not in (0, 1, 2, 5) or index != text_index or value != address:
            raise production.CompositionError(f"copy production image: wrong symbol address for {name}")


def _bind_production(root: Path, composed: ProductionImage, layout: _Layout,
                     inputs: dict[Path, bytes]) -> dict[str, object]:
    outputs = production.projections(root, composed.source)
    projection = _object(root / composed.source, outputs["recipe-members.json"])
    member = next(item for item in projection["payload"]["members"] if item["id"] == "copy-service")
    if member["placement"] is None or member["entry"] is None:
        raise production.CompositionError("copy production image: unresolved copy-service placement or entry")
    source = projection["binding"]["input"]
    _capture(inputs, production._path(root, source["path"]), source["sha256"])
    record_path = production._path(root, composed.build_record)
    record_bytes = _capture(inputs, record_path)
    record = _object(record_path, record_bytes)
    graph = _capture(inputs, production._path(root, composed.graph))
    blob = _capture(inputs, production._path(root, composed.path))
    image_ref = {"path": composed.path, "sha256": production.digest(blob)}
    production.validate_build_record(root, composed.source, record, outputs, graph, image_ref)
    artifact = record["artifacts"][member["artifact_slot"]]
    _capture(inputs, production._path(root, artifact["path"]), artifact["sha256"])

    placement = member["placement"]
    text_base = int(placement["text_base"], 16)
    loads = image.read_fixed_loads(blob, allow_empty_loads=True)
    text = next((segment for segment in loads.segments if segment.address == text_base), None)
    if text is None or text.flags != image.PF_R | image.PF_X or len(text.data) > placement["text_bytes"]:
        raise production.CompositionError("copy production image: missing or incompatible physical text load")
    region, = layout["regions"]
    code = bytes.fromhex(region["hex"])
    bases = [base for base in layout["checked_code_bases"] if base >= text_base
             and text.data.startswith(code, base - text_base)]
    if len(bases) != 1:
        raise production.CompositionError("copy production image: qualified RX bytes lack one observed placement")
    base, = bases
    public_abi = {name: base + offset for name, offset in layout["public_entry_offsets"].items()}
    _production_copy_symbols(blob, text, {member["entry"]: text_base, **public_abi})

    configuration = projection["binding"]["configuration"]
    memory = fixed_boot._memory(_capture(inputs, production._path(root, configuration["path"]),
                                         configuration["sha256"]))
    homes = [region for region in memory if region.executable and region.base <= text_base
             and text_base + len(text.data) <= region.base + region.size]
    if len(homes) != 1:
        raise production.CompositionError("copy production image: physical text lacks one executable memory class")
    return {
        "composition": source, "build_record": {"path": composed.build_record,
                                                 "sha256": production.digest(record_bytes)},
        "image": image_ref, "configuration": configuration, "member_artifact": artifact,
        "member_text": {"base": text_base, "bytes": len(text.data), "sha256": production.digest(text.data),
                        "memory_class": ("FirstClass", "SecondClass")[homes[0].memory_class]},
        "qualified_code": {"base": base, "bytes": len(code), "sha256": region["sha256"]},
        "declared_start": {"name": member["entry"], "address": text_base},
        "public_abi_addresses": public_abi, "installed_authority": None, "target_envelope": None,
    }


def export(root: Path, archive: Path, *, code_object: str | None = None,
           check_code_object: str | None = None,
           check_placements: Sequence[int] = (),
           composed_image: ComposedImage | None = None) -> dict[str, object]:
    """Bind retained bytes, including translated bases, raw objects or a composed image when selected."""
    if code_object is not None and check_code_object is not None:
        raise production.CompositionError("choose whether to write or check the copy development code object")
    if composed_image is not None and (code_object is not None or check_code_object is not None):
        raise production.CompositionError("choose between a raw copy development code object and a composed image")
    root = root.resolve()
    archive = archive.absolute()
    inputs: dict[Path, bytes] = {}
    report, assembly_receipt = _retained_report(root, inputs, RECEIPT, MANIFEST_SHA256)
    if (report["qualified_producer"] is not False or report["installed_entry"] is not None
            or report["production_admission"] is not False):
        raise production.CompositionError("copy development receipt has an unexpected acceptance claim")

    prepared = archive / "prepared"
    record_path = prepared / "source-record.json"
    record = _object(record_path, _capture(inputs, record_path, report["source_record_sha256"]))
    for name, sha in record["outputs"].items():
        if Path(name).is_absolute() or ".." in Path(name).parts or "\\" in name:
            raise production.CompositionError(f"copy development prepared output escapes its directory: {name}")
        _capture(inputs, prepared / name, sha)
    if {name: record["outputs"][name] for name in ADAPTERS} != report["adapters"]:
        raise production.CompositionError("copy development adapter inputs differ from the assembly report")

    artifacts = {Path(path).name: sha for path, sha in report["artifacts"].items()}
    compiled = archive / "standalone-2" / "direct.s"
    compiled_raw = _capture(inputs, compiled, artifacts[compiled.name])
    streams = [compiled_raw, *(inputs[prepared / adapter] for adapter in ADAPTERS)]
    stream = "\n".join(compiler_diff.normalize(raw.decode("utf-8")) for raw in streams)
    replica_paths = [archive / f"standalone-{number}" / "standalone-notification.elf" for number in (1, 2)]
    first, second = [_capture(inputs, path, artifacts[path.name]) for path in replica_paths]
    if first != second:
        raise production.CompositionError("retained copy development harness replicas differ")
    layout = _assemble(stream, copy_envelope.read_elf(first), report["assembled_member_ranges_in_harness"],
                       check_placements)
    result: dict[str, object] = {
        "schema_version": 1,
        "kind": "retained-copy-development-export",
        "member": "copy-service",
        "assembly_receipt": assembly_receipt,
        "source_record_sha256": report["source_record_sha256"],
        "compiler_stream_sha256": production.digest(compiled_raw),
        "adapter_sha256": report["adapters"],
        "comparison_harness_sha256": production.digest(first),
        **layout,
        "installed_entry": None,
        "qualified_producer": False,
        "production_admission": False,
    }
    return _finish_export(root, inputs, layout, result, code_object, check_code_object, composed_image)


def _finish_export(root: Path, inputs: dict[Path, bytes], layout: _Layout,
                   result: dict[str, object], code_object: str | None, check_code_object: str | None,
                   composed_image: ComposedImage | None) -> dict[str, object]:
    if composed_image is not None:
        result["composed_image"] = _bind_composed(root, composed_image, layout, inputs)
    relative = code_object if code_object is not None else check_code_object
    if relative is None:
        _stable(inputs)
        return result
    region = layout["regions"][0]
    code = bytes.fromhex(region["hex"])
    if code_object is not None:
        _publish_code(root, code_object, code, inputs)
    else:
        _stable(inputs)
        if not _matches_code(_code_path(root, relative, inputs), code):
            raise production.CompositionError("copy development code object differs from retained RX bytes")
    result["code_object"] = {"path": relative, "bytes": region["length"], "sha256": region["sha256"]}
    return result


def export_qualified(root: Path, prepared: Path, target: Path, *,
                     code_object: str | None = None, check_code_object: str | None = None,
                     composed_image: ComposedImage | None = None,
                     production_image: ProductionImage | None = None) -> dict[str, object]:
    """Replay the qualified retained stream and bind its complete RX placement."""
    if sum(item is not None for item in (code_object, check_code_object, composed_image, production_image)) > 1:
        raise production.CompositionError("choose one copy product handoff")
    root = root.resolve()
    prepared, target = prepared.absolute(), target.absolute()
    inputs: dict[Path, bytes] = {}
    activation, activation_receipt = _retained_report(
        root, inputs, QUALIFIED_ACTIVATION, QUALIFIED_ACTIVATION_SHA256)
    qualification, qualification_receipt = _retained_report(
        root, inputs, COMPILER_QUALIFICATION, COMPILER_QUALIFICATION_SHA256)
    artifacts = {Path(path).name: sha for path, sha in activation["inputs_sha256"].items()}
    record_path = target / copy_package.TARGET_RECORD
    record = _object(record_path, _capture(inputs, record_path, artifacts[record_path.name]))
    raw = _capture(inputs, target / copy_package.TARGET_STREAM, artifacts[copy_package.TARGET_STREAM])
    if (record["format"] != "verifiedos-copy-package-target-1" or record["member"] != "copy-service"
            or record["assembly_sha256"] != production.digest(raw)
            or record["installed_entry_set"] is not None or record["production_admission"] is not False):
        raise production.CompositionError("qualified copy target record does not bind the standalone stream")
    lock = compiler_provenance.q39_lock(root)
    _capture(inputs, lock)
    producer = compiler_provenance.portable(record["compiler_provenance"], lock)
    if not any(item["passed"] is True and all(item[key] == producer[key] for key in (
            "compiler_sha256", "revision", "source_count", "build_receipt"))
            for item in qualification["compiler_provenance_read_verdict"].values()):
        raise production.CompositionError("copy producer differs from the qualified Q39 compiler")

    source_path = prepared / copy_package.RECORD
    source = _object(source_path, _capture(inputs, source_path, record["source_record_sha256"]))
    if set(source["sources"]) != set(copy_package.source_paths(root)):
        raise production.CompositionError("qualified copy source population differs from the current recipe")
    for relative, expected in source["sources"].items():
        _capture(inputs, root / relative, expected)
    adapters = [_capture(inputs, prepared / name, source["outputs"][name]) for name in ADAPTERS]
    suffix = b"\n" + b"\n".join(adapters)
    target_components = {"compiled_c": production.digest(raw[:-len(suffix)]),
                         **{name: production.digest(data) for name, data in zip(ADAPTERS, adapters, strict=True)}}
    if not raw.endswith(suffix) or target_components != record["components_sha256"]:
        raise production.CompositionError("qualified copy stream differs from its complete compiler and adapter inputs")

    layout, _ = _qualified_layout(root, inputs, raw, record, activation)
    result: dict[str, object] = {
        "schema_version": 1, "kind": "retained-copy-qualified-export", "member": "copy-service",
        "activation_receipt": activation_receipt,
        "qualification_receipt": qualification_receipt,
        "target_record_sha256": production.digest(inputs[record_path]),
        "source_record_sha256": record["source_record_sha256"],
        "assembly_sha256": record["assembly_sha256"], "compiler_provenance": producer,
        **layout, "installed_entry": None, "qualified_producer": True, "production_admission": False,
    }
    if production_image is not None:
        result["production_image"] = _bind_production(root, production_image, layout, inputs)
    return _finish_export(root, inputs, layout, result, code_object, check_code_object, composed_image)


# The December 24 table changes BF16 syntax and vector source locations. All
# assembler rows in the qualified service, including its guards, are identical.
COPY_DIALECT_REFRESH: Final = (
    "96b1566899c8f7765c6350e7d3446b5e4b9e97f3df745d80db84ac377fa2a587",
    "1ee4e6d6bd072110987cfb65ad5f39b5a619a1f0c7866cf2aa84f54375387c04",
)


def same_copy_assembly(recorded: dict[str, Any], current: dict[str, Any]) -> bool:
    """Compare every observed field, allowing only the reviewed table transition."""
    key = "dialect_table_sha256"
    if key not in recorded or key not in current:
        return False
    if (recorded[key], current[key]) == COPY_DIALECT_REFRESH:
        current = {**current, key: recorded[key]}
    return package_artifacts.canonical(current) == package_artifacts.canonical(recorded)


def _qualified_layout(root: Path, inputs: dict[Path, bytes], raw: bytes, record: dict[str, Any],
                      activation: dict[str, Any]) -> tuple[_Layout, list[asm.Site]]:
    """Reassemble one bound stream at every placement observed by the qualified producer."""
    table = root / dialect.TABLE_PATH
    table_raw = _capture(inputs, table)
    if dialect._load(root) != dialect.TABLE:
        raise production.CompositionError("qualified copy assembler loaded a different dialect table")
    stream = compiler_diff.normalize(raw.decode("utf-8"))
    assembler = asm.Assembler(stream, "qualified copy-service export")
    sections, symbols, _ = assembler.assemble(record_sites=True)
    text, data = sections
    code = bytes(text.data)
    entries = {name: address - text.addr for name, (section, address) in symbols.items()
               if name in copy_envelope.PUBLIC_ENTRIES and section == ".text"}
    observed = {
        "dialect_table_sha256": production.digest(table_raw), "instructions": len(assembler.sites),
        "public_entry_offsets": entries,
        "sections": {section.name: {"address": section.addr, "bytes": len(section.data),
                                    "sha256": production.digest(bytes(section.data))} for section in sections},
    }
    if (not code or data.data or set(entries) != set(copy_envelope.PUBLIC_ENTRIES)
            or not same_copy_assembly(record["assembly_observation"], observed)):
        raise production.CompositionError("qualified copy reassembly differs from its recorded RX/ABI population")
    bases = []
    identity = production.digest(code)
    for name in ("lower", "upper"):
        run = activation["results"][name]
        if run["htif_exit"] != 0 or run["code_sha256"] != identity or run["code_bytes"] != len(code):
            raise production.CompositionError("qualified copy activation does not bind the reassembled code")
        bases.append(int(run["copy_base"], 16))
    layout: _Layout = {
        "regions": [{"offset": 0, "length": len(code), "permissions": "rx", "sha256": identity, "hex": code.hex()}],
        "public_entry_offsets": entries,
        "checked_code_bases": _check_layouts(stream, code, symbols, text.addr, data.addr, bases),
    }
    return layout, assembler.sites
