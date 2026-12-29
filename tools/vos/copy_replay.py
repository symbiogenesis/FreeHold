# SPDX-License-Identifier: Apache-2.0
"""Replay the [fixed copy fixture](../composer/README.md#current-copy-handoff) on a source-bound simulator."""

import gzip
import tempfile
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Final

from vos import (
    assembly_sources,
    copy_activation,
    copy_package,
    copy_service,
    copy_switch,
    copy_switch_trace,
    fixed_boot,
    fixed_composition,
    image,
    python_dependencies,
    simulator_build,
    trace,
)
from vos import composition_copy as product
from vos import composition_copy_activation as activation
from vos import composition_copy_handoff as handoff
from vos import package_artifacts as cas
from vos.atomic import atomic_path
from vos.receipts import digest, digest_bytes

_HANDOFF: Final = "docs/implementation/retained-evidence/m71a-copy-handoff-20261220/handoff.json"
_MANIFEST: Final = "7e1c2e41bf09a38c621589fd1dd6847e62c407561b1410f516e658dba09b4ee9"
def _failure(status: int) -> list[str]:
    return ["the emulator process exited 1, whatever its output said", f"HTIF exit {status}",
            "--refresh refused: expected digests require a clean run and unchanged inputs"]


_FAULT_FINDINGS: Final = _failure(156)


@dataclass(frozen=True)
class _Product:
    reference: dict[str, str]
    record: dict[str, Any]
    cases: dict[str, Any]
    body: bytes
    offsets: dict[str, int]
    config: copy_service.Config

    @property
    def generation(self) -> int:
        return self.config.generation


def _load(root: Path, inputs: dict[Path, bytes]) -> _Product:
    """Recover the exact compiler output from the retained ELF, excluding its trap guard."""
    record, reference = product._retained_report(root, inputs, _HANDOFF, _MANIFEST)
    cleanup, previous = product._retained_report(root, inputs, handoff._CLEANUP, handoff._CLEANUP_SHA256)
    source, target = record["source_record"], record["target_record"]
    config = copy_service.configuration(root)
    if (record["execution_reference"] != previous or record["member"] != "copy-service"
            or target["source_record_sha256"] != digest_bytes(copy_package._encoded(source))
            or record["generation"] != config.generation):
        raise ValueError("copy replay source, generation or execution identity differs")
    path = (root / handoff._CLEANUP).with_name("success.elf.gz")
    manifest = product._object(path.with_name("manifest.json"), inputs[path.with_name("manifest.json")])
    blob = gzip.decompress(product._capture(inputs, path, manifest["files"][path.name]["stored_sha256"]))
    placed = image.read_fixed_loads(blob).segments[2]
    assembly = target["assembly_observation"]
    text = assembly["sections"][".text"]
    body = placed.data[:text["bytes"]]
    if (digest_bytes(blob) != record["layouts"]["lower"]["image_sha256"]
            or len(body) != text["bytes"] or digest_bytes(body) != text["sha256"]
            or assembly["sections"][".data"]["bytes"] != 0
            or copy_activation.padded(body, placed.address) != placed.data
            or assembly["public_entry_offsets"] != cleanup["public_entry_offsets"]):
        raise ValueError("copy replay differs from the complete qualified product")
    return _Product(reference, record, cleanup["results"], body, assembly["public_entry_offsets"],
                    config)


def _store(directory: Path, name: str, context: dict[str, str], source: bytes, entry: int,
           exports: dict[str, int], code: bytes, data: bytes | None = None) -> str:
    """Use the fixture proof slots only for explicit declarations of missing evidence."""
    objects: dict[str, bytes] = {}

    def ref(raw: bytes) -> dict[str, object]:
        identity = digest_bytes(raw)
        objects[identity] = raw
        return {"sha256": identity, "bytes": len(raw)}

    regions = [{"name": "text", "kind": "code", "offset": 0, "memory_class": 0,
                "alignment": 4, "object": ref(code)}]
    if data is not None:
        regions.append({"name": "data", "kind": "initializer", "offset": copy_activation.DATA_OFFSET,
                        "memory_class": 0, "alignment": 8, "object": ref(data)})
    manifest = cas.canonical({
        "schema_version": 1, "package_id": name, "context": context,
        "source_closure": ref(source), "contract": ref(b"private copy fixture only, depth one, terminal cleanup"),
        "span": len(code) if data is None else copy_activation.DATA_OFFSET + len(data),
        "alignment": 16, "entry": entry, "regions": regions,
        "exports": [{"name": label, "offset": offset} for label, offset in sorted(exports.items())],
        "proofs": {"derivation_template": ref(b"fixture only: TAL derivation unavailable"),
                   "correspondence": ref(b"fixture only: correspondence unavailable"),
                   "hyperproperties": []}})
    return cas.store(directory, cas.Artifact(digest_bytes(manifest), manifest, tuple(objects.items())))


@dataclass(frozen=True)
class _Case:
    name: str
    fault: str | None
    recipe: str
    binding: dict[str, Any]
    loads: image.FixedElfLoads
    switched: bool = False


def _compose(root: Path, destination: Path, selected: _Product, context: dict[str, str],
             placement: str, fault: str | None, *, switched: bool = False) -> _Case:
    name = placement if fault is None else f"{placement}-{fault}"
    layout = selected.record["layouts"][placement]
    base = layout["entry"]
    address = base + copy_activation.SERVICE_OFFSET
    body, offsets = selected.body, selected.offsets
    if {key: address + offset for key, offset in offsets.items()} != layout["public_abi_addresses"]:
        raise ValueError(f"{name}: exported addresses differ")
    store = destination / "store"
    clients: list[dict[str, str | int]] = []
    if switched:
        caller, client = copy_switch.programs(base, offsets, body, selected.generation, fault)
        artifact = _store(store, "copy-client", context, client.source.encode(), 0, {}, client.text)
        clients.append({"artifact": artifact, "base": base + copy_switch.CLIENT_OFFSET})
    else:
        caller = copy_activation.controller(base, offsets, body, selected.generation)
        if digest_bytes(caller.source.encode()) != layout["caller_source_sha256"]:
            raise ValueError(f"{name}: caller differs")
    service_fault = None if switched else fault
    code = body if service_fault is None else copy_activation.fault_control(body, offsets, service_fault)
    tohost = caller.symbols["tohost"][1]
    owner = _store(store, "copy-switcher" if switched else "activation-caller", context, caller.source.encode(), 0,
                   {"tohost": tohost - base}, caller.text, caller.initializer)
    source = cas.canonical({"source_record": selected.record["source_record"],
                            "target_record": selected.record["target_record"], "fault_entry": service_fault})
    member = _store(store, "copy-service", context, source, offsets[copy_activation.CALLS[0]], offsets,
                    copy_activation.padded(code, address))
    directory = destination / name
    directory.mkdir()
    store_name = store.relative_to(root).as_posix()
    relative = directory.relative_to(root).as_posix()
    recipe, elf, observation = (f"{relative}/{file}" for file in ("composition.json", "image.elf", "boot.json"))
    memory = fixed_boot._memory((root / handoff._CONFIG).read_bytes())
    (root / recipe).write_bytes(cas.canonical({
        "schema_version": 1, "context": context, "entry": owner,
        "packages": [{"artifact": owner, "base": base}, *clients, {"artifact": member, "base": address}],
        "memory": [asdict(region) for region in memory]}))
    binding = fixed_composition.compose(root, recipe, store_name, elf)
    blob = (root / elf).read_bytes()
    if not switched:
        reference = layout if fault is None else layout["terminal_controls"][fault]
        if (digest_bytes(blob) != reference["image_sha256"]
                or selected.cases[name]["image_sha256"] != reference["image_sha256"]):
            raise ValueError(f"{name}: composed image differs from the handoff")
    (root / observation).write_bytes(cas.canonical({
        "schema_version": 1, "name": name, "composition": recipe, "store": store_name, "image": elf,
        "configuration": handoff._CONFIG, "inst_limit": 100000, "tohost": hex(tohost), "expected": None}))
    return _Case(name, fault, observation, binding, image.read_fixed_loads(blob), switched)


def _observe(selected: _Product, case: _Case, lines: list[str]) -> dict[str, Any]:
    if case.switched:
        observed = copy_switch_trace.observe(case.loads, selected.offsets, selected.body, selected.config,
                                             lines, case.fault)
        return {"observed": observed, "memory": handoff._memory(case.loads.segments[1], lines)}
    observed = activation.observe_isolated(case.loads, selected.offsets, selected.body, selected.generation,
                                           lines, fault=case.fault)
    if cas.canonical(observed) != cas.canonical(selected.cases[case.name]["observed"]):
        raise ValueError(f"{case.name}: transfer or trace differs from retained execution")
    return {"observed": observed, "memory": handoff._memory(case.loads.segments[1], lines)}


def _execute(root: Path, work: Path, simulator: Path, selected: _Product, case: _Case,
             simulator_sha: str) -> dict[str, Any]:
    positive = case.fault is None
    status = 0 if positive else copy_switch.FAILURE if case.switched else 156
    previous = None
    result: dict[str, Any] = {"composition": case.binding}
    for phase in ("capture", "replay"):
        capture = phase == "capture"
        path = work / case.name / phase
        recipe = fixed_boot.load_recipe(root, case.recipe)
        if (recipe.expected is not None) != (positive and not capture):
            raise ValueError(f"{case.name}: unexpected saved expectations")
        run = fixed_boot.run(root, recipe, path, simulator, timeout=30, keep_trace=True,
                             refresh=capture or not positive)
        if (run["timed_out"] or run["refreshed"] != (capture and positive)
                or run["findings"] != ([] if positive else _failure(status))
                or run["htif_exit"] != status
                or run["simulator_sha256"] != simulator_sha
                or run["configuration_sha256"] != selected.record["source_record"]["sources"][handoff._CONFIG]
                or run["composition"] != case.binding):
            raise ValueError(f"{case.name}: {phase} boot binding or verdict differs: {run['findings']}")
        raw = (path / "trace.log").read_bytes()
        lines = raw.decode().splitlines()
        checked = _observe(selected, case, lines)
        records = trace.normalize_commit(lines)
        if (run["trace_digest"] != checked["observed"]["trace_digest"]
                or (previous is not None and records != previous)):
            raise ValueError(f"{case.name}: commit trace differs between observers or runs")
        previous = records
        result[phase] = {"log_sha256": digest_bytes(raw), "htif_exit": run["htif_exit"],
                         "records": run["records"], "findings": run["findings"], "refreshed": run["refreshed"]}
    if not positive and fixed_boot.load_recipe(root, case.recipe).expected is not None:
        raise ValueError(f"{case.name}: fault refreshed expectations")
    result.update(checked)
    (root / case.recipe).with_name("replay.log.gz").write_bytes(gzip.compress(raw, mtime=0))
    return result


def _context(receipt_sha: str) -> dict[str, str]:
    return {key: digest_bytes(f"copy-fixture/{key}/{receipt_sha}".encode()) for key in
            ("target", "specification", "model", "descriptor", "profile", "decoder", "dictionary")}


def _lower(root: Path, lane: Path, output: str, compiler: Path, selected: _Product,
           inputs: dict[Path, bytes]) -> _Product:
    """Refresh source provenance while retaining exact qualified code and layout checks."""
    with tempfile.TemporaryDirectory(prefix="switch-lower-", dir=lane) as work:
        result = handoff.export(root, compiler, Path(work), output + "/lowering")
    path = fixed_composition.store_path(root, output + "/lowering/handoff.json")
    raw = product._capture(inputs, path, str(result["handoff_sha256"]))
    record = product._object(path, raw)
    if any(record[key] != selected.record[key] for key in (
            "layouts", "service_words", "generation", "compiler_qualification", "execution_reference")):
        raise ValueError("new copy handoff differs from the qualified object")
    return replace(selected, record=record, reference={"path": path.relative_to(root).as_posix(),
                                                       "sha256": digest_bytes(raw)})


def run(root: Path, lane: Path, build: Path, output: str, *, compiler: Path | None = None) -> dict[str, object]:
    """Build fixed fixtures, then require the complete capture and independent replay matrix."""
    root = root.resolve()
    if not build.is_absolute() or not build.resolve().is_relative_to(lane.resolve()):
        raise ValueError("use an absolute focused simulator directory in the current lane")
    build = build.resolve()
    simulator = build / "build" / simulator_build.ARTIFACT
    receipt = build / "simulator-build.json"
    inputs: dict[Path, bytes] = {}
    receipt_sha = digest_bytes(product._capture(inputs, receipt))
    evidence = simulator_build.read(root, simulator, receipt)
    simulator_sha = digest(simulator)
    selected = _load(root, inputs)
    destination = fixed_composition.store_path(root, output)
    if compiler is not None:
        destination.mkdir(parents=True)
        selected = _lower(root, lane, output, compiler, selected, inputs)
    for path, expected in selected.record["source_record"]["sources"].items():
        product._capture(inputs, root / path, expected)
    sources = (*python_dependencies.sources(root, ("tools/vos/cli/boot.py",)), *assembly_sources.PACKAGE_DATA)
    helpers = {name: digest_bytes(inputs[root / name] if root / name in inputs else
                                  product._capture(inputs, root / name)) for name in sources}
    if compiler is None:
        destination.mkdir(parents=True)
    context = _context(receipt_sha)
    results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="copy-replay-", dir=lane) as temporary:
        controls = copy_activation.CALLS if compiler is None else copy_switch.CONTROLS
        service = None
        for fault in (None, *controls):
            lower, upper = (_compose(root, destination, selected, context, placement, fault, switched=compiler is not None)
                            for placement in ("lower", "upper"))
            artifact = lower.binding["packages"][-1]["artifact"]
            if (artifact != upper.binding["packages"][-1]["artifact"]
                    or (compiler is not None and service is not None and artifact != service)):
                raise ValueError("translated layout changed the copy artifact")
            service = artifact
            for case in (lower, upper):
                results[case.name] = _execute(root, Path(temporary), simulator, selected, case, simulator_sha)
    report = cas.canonical({
        "schema_version": 1, "scope": "fixed-copy-fixture" if compiler is None else "protected-copy-fixture",
        "handoff": selected.reference,
        "sources": helpers, "simulator_build_sha256": receipt_sha, "simulator_sha256": simulator_sha,
        "configuration_sha256": digest_bytes(inputs[root / handoff._CONFIG]),
        "results": results, "production_admission": False, "authenticated_handoff": False,
        "full_model_acceptance": "pending", "final_target_acceptance": False})
    with atomic_path(destination / "report.json") as pending:
        pending.write_bytes(report)
        if simulator_build.read(root, simulator, receipt) != evidence or digest(simulator) != simulator_sha:
            raise ValueError("focused simulator changed during copy replay")
        for name, row in results.items():
            log = destination / name / "replay.log.gz"
            if digest_bytes(gzip.decompress(log.read_bytes())) != row["replay"]["log_sha256"]:
                raise ValueError(f"{name}: trace changed before publication")
        product._stable(inputs)
        if fixed_composition.store_path(root, output) != destination or pending.read_bytes() != report:
            raise ValueError("copy replay report changed before publication")
    return {"output": output, "report_sha256": digest_bytes(report), "simulator_sha256": simulator_sha,
            "replayed": list(results), "production_admission": False}
