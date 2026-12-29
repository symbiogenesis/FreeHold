# SPDX-License-Identifier: Apache-2.0
"""Join a current lowering to the [bounded private caller](../composer/README.md#current-copy-handoff).

Reconstruct complete ELFs from producer bytes before reading any archived trace.
Only the retained traces supply execution observations.
"""

import gzip
import tempfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from vos import (
    asm,
    assembly_sources,
    compiler_provenance,
    copy_activation,
    copy_package,
    copy_service,
    dialect,
    fixed_composition,
    image,
    package_artifacts,
    python_dependencies,
    trace,
)
from vos import composition_copy as product
from vos import composition_copy_activation as activation
from vos.atomic import atomic_path
from vos.receipts import digest_bytes

_CLEANUP: Final = "docs/implementation/retained-evidence/m71a-copy-cleanup-20261213/report.json"
_CLEANUP_SHA256: Final = "64980a4d2df1fb4c23862839d22381f99f304f95442db995b6cf135944eb7d3b"
_CONFIG: Final = "model/config/verifiedos.json"


def _memory(data: image.LoadSegment, lines: list[str]) -> dict[str, int | str]:
    """Replay the single-initiator RAM history, including capability spills and scrub tags."""
    state = bytearray(data.data)
    tags: set[int] = set()
    reads = tagged_reads = writes = peak = 0
    for line in lines:
        if not line.startswith(("R ", "W ")):
            continue
        parsed = trace.parse_commit_line(line)
        if parsed is None:
            raise ValueError("malformed copy memory effect")
        kind, _, (address, width, tag, value), _ = parsed
        start = address - data.address
        end = start + width
        if (width not in (1, 2, 4, 8) or address % width or start < 0 or end > len(state)
                or value.bit_length() > width * 8 or (tag and width != 8)):
            raise ValueError(f"invalid copy memory effect at {address:#x}")
        raw = value.to_bytes(width, "little")
        granule = address & ~7
        if kind == "R":
            if state[start:end] != raw or tag != int(width == 8 and granule in tags):
                raise ValueError(f"copy read differs from last written bytes or tag at {address:#x}")
            reads += 1
            tagged_reads += tag
        else:
            state[start:end] = raw
            tags.discard(granule)
            if tag:
                tags.add(granule)
                peak = max(peak, len(tags))
            writes += 1
    if tags:
        raise ValueError("copy handoff retained tagged memory after terminal cleanup")
    return {"reads": reads, "tagged_reads": tagged_reads, "writes": writes,
            "peak_tagged_granules": peak, "terminal_data_sha256": digest_bytes(bytes(state))}


def _words(body: bytes, base: int, sites: list[asm.Site], placed: bytes) -> dict[str, object]:
    """Account for every executable word, including alignment beyond the compiler stream."""
    if len(body) != len(sites) * 4 or not placed.startswith(body) or len(placed) % 4:
        raise ValueError("copy instruction population differs from the service object")
    opcodes = []
    for index, site in enumerate(sites):
        offset = index * 4
        if (site.section != ".text" or site.address != base + offset
                or site.word != int.from_bytes(body[offset:offset + 4], "little")):
            raise ValueError(f"copy instruction site differs at offset {offset:#x}")
        opcodes.append(site.opcode)
    for offset in range(len(body), len(placed), 4):
        if int.from_bytes(placed[offset:offset + 4], "little") != dialect.encode("ebreak", [], base + offset):
            raise ValueError("copy executable padding must be a breakpoint")
        opcodes.append("ebreak")
    return {"body_bytes": len(body), "guard_bytes": len(placed) - len(body),
            "opcodes_by_word": opcodes, "counts": dict(sorted(Counter(opcodes).items()))}


def _build(controller: copy_activation.Controller, base: int, service: bytes) -> bytes:
    return image.elf_bytes([
        image.FixedSection(".activation-caller.text", base, controller.text, executable=True),
        image.FixedSection(".activation-caller.data", base + copy_activation.DATA_OFFSET,
                           controller.initializer, writable=True),
        image.FixedSection(".copy-service.text", base + copy_activation.SERVICE_OFFSET,
                           service, executable=True)],
        {"tohost": (".activation-caller.data", controller.symbols["tohost"][1])}, base)


def _replay(root: Path, inputs: dict[Path, bytes], case: dict[str, Any], elf: bytes,
            body: bytes, offsets: dict[str, int], generation: int, fault: str | None) -> dict[str, Any]:
    stem = "success" if fault is None else "aborted"
    owner = root / _CLEANUP
    manifest = owner.with_name("manifest.json")
    files = product._object(manifest, inputs[manifest])["files"]

    def read(name: str) -> bytes:
        ref = files[name]
        compressed = product._capture(inputs, owner.with_name(name), ref["stored_sha256"])
        raw = gzip.decompress(compressed)
        if len(raw) != ref["bytes"] or digest_bytes(raw) != ref["sha256"]:
            raise ValueError(f"copy replay member differs from manifest: {name}")
        return raw

    if read(stem + ".elf.gz") != elf:
        raise ValueError("copy replay ELF differs from the reconstructed image")
    raw = read(stem + ".log.gz")
    if digest_bytes(raw) != case["replay_sha256"]:
        raise ValueError("copy replay trace differs from the selected case")
    lines = raw.decode("utf-8").splitlines()
    loads = image.read_fixed_loads(elf)
    observed = activation.observe_isolated(loads, offsets, body, generation, lines, fault=fault)
    if package_artifacts.canonical(observed) != package_artifacts.canonical(case["observed"]):
        raise ValueError("copy replay observations differ from the retained handoff")
    service = loads.segments[2]
    visited = {int(line.split()[1], 16) - service.address
               for line in trace.iter_commit(lines) if line.startswith("I ")}
    offsets_seen = sorted(offset for offset in visited if 0 <= offset < len(service.data))
    return {"trace_sha256": case["replay_sha256"], "observed": observed,
            "retired_service_offsets": offsets_seen, "memory": _memory(loads.segments[1], lines)}


def _images(root: Path, inputs: dict[Path, bytes], layout: product._Layout, generation: int,
            cleanup: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    region, = layout["regions"]
    body = bytes.fromhex(region["hex"])
    offsets = layout["public_entry_offsets"]
    if (cleanup["generation"] != generation or cleanup["public_entry_offsets"] != offsets
            or cleanup["service_body_sha256"] != digest_bytes(body) or cleanup["service_body_bytes"] != len(body)):
        raise ValueError("copy cleanup reference differs from the current product or generation")
    layouts: dict[str, Any] = {}
    images: dict[str, bytes] = {}
    for name, address in zip(("lower", "upper"), layout["checked_code_bases"], strict=True):
        base = address - copy_activation.SERVICE_OFFSET
        controller = copy_activation.controller(base, offsets, body, generation)
        controls: dict[str, Any] = {}
        for fault in (None, *copy_activation.CALLS):
            key = name if fault is None else f"{name}-{fault}"
            expected = cleanup["results"][key]
            code = body if fault is None else copy_activation.fault_control(body, offsets, fault)
            padded = copy_activation.padded(code, address)
            blob = _build(controller, base, padded)
            if (expected["service_base"] != address or expected["service_sha256"] != digest_bytes(padded)
                    or expected["image_sha256"] != digest_bytes(blob)
                    or expected["htif_exit"] != (0 if fault is None else 156)):
                raise ValueError(f"copy handoff image differs from the retained case: {key}")
            replay = None
            if name == "lower" and fault in (None, copy_activation.CALLS[0]):
                replay = _replay(root, inputs, expected, blob, body, offsets, generation, fault)
            if fault is not None:
                controls[fault] = {"image_sha256": digest_bytes(blob), "raw_replay": replay}
                continue
            images[f"{name}.elf"] = blob
            loads = image.read_fixed_loads(blob)
            frame, grants = activation._private_grants(loads.segments[1], loads.segments[2], offsets)
            layouts[name] = {
                "image_sha256": digest_bytes(blob), "entry": loads.entry,
                "loads": [{"base": s.address, "bytes": len(s.data), "flags": s.flags,
                           "sha256": digest_bytes(s.data)} for s in loads.segments],
                "caller_source_sha256": digest_bytes(controller.source.encode()),
                "public_abi_addresses": {label: address + offset for label, offset in offsets.items()},
                "private_frame": frame.describe(),
                "slots": {role: {"address": frame.base + index * 8, **grant.describe()}
                          for index, (role, grant) in enumerate(grants.items())},
                "raw_replay": replay, "terminal_controls": controls}
    return layouts, images


def _qualified(root: Path, inputs: dict[Path, bytes], compiler: Path, reference: dict[str, Any]) -> dict[str, str]:
    """Check the selected compiler and its actual inputs before starting a fresh lowering."""
    qualification, receipt = product._retained_report(
        root, inputs, product.COMPILER_QUALIFICATION, product.COMPILER_QUALIFICATION_SHA256)
    lock = compiler_provenance.q39_lock(root)
    producer, files = compiler_provenance.read(compiler, lock)
    if (producer != reference["compiler_provenance"]
            or not any(item["passed"] is True and all(item[key] == producer[key] for key in (
                "compiler_sha256", "revision", "source_count", "build_receipt"))
                for item in qualification["compiler_provenance_read_verdict"].values())):
        raise ValueError("copy handoff requires the qualified retained compiler")
    expected = reference["compiler_receipts_sha256"]
    if (len(files) != len(expected) or {Path(k).name: v for k, v in files.items()}
            != {Path(k).name: v for k, v in expected.items()}):
        raise ValueError("copy handoff compiler receipts differ")
    if copy_package._target_inputs(compiler)[1] != reference["compiler_inputs_sha256"]:
        raise ValueError("copy handoff compiler inputs differ")
    return receipt


def _publish(root: Path, output: str, files: dict[str, bytes], record: bytes, recheck: Callable[[], None]) -> None:
    """Reserve a new directory, then publish the receipt last after checking all exported bytes."""
    destination = fixed_composition.store_path(root, output)
    destination.mkdir(parents=True)
    for name, blob in files.items():
        with atomic_path(destination / name) as pending:
            pending.write_bytes(blob)
    with atomic_path(destination / "handoff.json") as pending:
        pending.write_bytes(record)
        recheck()
        if (fixed_composition.store_path(root, output) != destination
                or {item.name for item in destination.iterdir()} != {*files, pending.name}
                or not package_artifacts._same_file(pending, record)
                or any(not package_artifacts._same_file(destination / name, blob) for name, blob in files.items())):
            raise ValueError("copy handoff output changed before publication")


def export(root: Path, compiler: Path, work: Path, output: str) -> dict[str, object]:
    """Build current source privately and publish a complete standalone candidate on success."""
    root, compiler = root.resolve(), compiler.resolve(strict=True)
    destination = fixed_composition.store_path(root, output)
    if destination.exists():
        raise ValueError("copy handoff requires a fresh output directory")
    inputs: dict[Path, bytes] = {}
    helpers = (*python_dependencies.sources(root, ("tools/vos/composition_copy_handoff.py",)),
               *assembly_sources.PACKAGE_DATA)
    observer = {path: digest_bytes(product._capture(inputs, root / path)) for path in helpers}
    original, original_ref = product._retained_report(
        root, inputs, product.QUALIFIED_ACTIVATION, product.QUALIFIED_ACTIVATION_SHA256)
    historical, historical_ref = product._retained_report(
        root, inputs, Path(product.QUALIFIED_ACTIVATION).with_name(copy_package.TARGET_RECORD).as_posix(),
        product.QUALIFIED_ACTIVATION_SHA256)
    cleanup, cleanup_ref = product._retained_report(root, inputs, _CLEANUP, _CLEANUP_SHA256)
    bound = {Path(k).name: v for k, v in original["inputs_sha256"].items()}
    if (cleanup["reference"] != original_ref or historical_ref["sha256"] != bound[copy_package.TARGET_RECORD]
            or historical["assembly_sha256"] != bound[copy_package.TARGET_STREAM]):
        raise ValueError("copy handoff target and execution receipts disagree")
    product._capture(inputs, root / _CONFIG, bound[Path(_CONFIG).name])
    qualification = _qualified(root, inputs, compiler, historical)
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="copy-handoff-", dir=work) as scratch:
        prepared, target = Path(scratch) / "source", Path(scratch) / "target"
        source = copy_package.prepare(root, prepared)
        record = copy_package._lower(root, prepared, target, compiler, lock=compiler_provenance.q39_lock(root))
        raw = product._capture(inputs, target / copy_package.TARGET_STREAM, historical["assembly_sha256"])
        observation = record.get("assembly_observation")
        if (any(record[key] != historical[key] for key in (
                "compiler_provenance", "compiler_inputs_sha256", "components_sha256", "assembly_sha256"))
                or not isinstance(observation, dict)
                or not product.same_copy_assembly(historical["assembly_observation"], observation)
                or product._capture(inputs, target / copy_package.TARGET_RECORD) != copy_package._encoded(record)
                or record["source_record_sha256"] != digest_bytes(copy_package._encoded(source))):
            raise ValueError("current copy lowering differs from its source or qualified emission")
        layout, sites = product._qualified_layout(root, inputs, raw, historical, original)
        generation = copy_service.configuration(root).generation
        layouts, images = _images(root, inputs, layout, generation, cleanup)
        body = bytes.fromhex(layout["regions"][0]["hex"])
        words = _words(body, historical["assembly_observation"]["sections"][".text"]["address"],
                       sites, image.read_fixed_loads(images["lower.elf"]).segments[2].data)
        result = {
            "schema_version": 1, "kind": "standalone-copy-handoff", "member": "copy-service",
            "source_record": source, "target_record": record, "compiler_qualification": qualification,
            "historical_target": historical_ref, "activation_reference": original_ref,
            "execution_reference": cleanup_ref, "execution_model_revision": cleanup["model"]["revision"],
            "generation": generation, "observer_sources": observer, "service_words": words, "layouts": layouts,
            "fresh_execution": False, "installed_authority": None, "authenticated_handoff": False,
            "production_admission": False, "final_target_acceptance": False}
        encoded = package_artifacts.canonical(result)

        def recheck() -> None:
            if (copy_package.check(root, prepared) != source
                    or _qualified(root, inputs, compiler, historical) != qualification):
                raise ValueError("copy handoff sources or producer changed before publication")
            product._stable(inputs)

        _publish(root, output, {**images, copy_package.TARGET_STREAM: raw}, encoded, recheck)
    return {"output": output, "handoff_sha256": digest_bytes(encoded),
            "images": {name: digest_bytes(blob) for name, blob in images.items()},
            "assembly_sha256": record["assembly_sha256"], "source_record_sha256": record["source_record_sha256"],
            "fresh_execution": False, "production_admission": False}
