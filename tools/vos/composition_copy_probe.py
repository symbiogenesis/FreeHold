# SPDX-License-Identifier: Apache-2.0
"""Execute the [roster entry](../composer/README.md#copy-service-roster-entry) with the protected fixture."""

import gzip
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from vos import (
    boot,
    composer,
    composition_copy,
    composition_copy_handoff,
    composition_copy_member,
    copy_activation,
    copy_service,
    copy_switch,
    copy_switch_trace,
    dialect,
    fixed_composition,
    image,
    python_dependencies,
    shared_simulator,
    simulator_build,
    trace,
)
from vos.atomic import atomic_path
from vos.receipts import digest_bytes


@dataclass(frozen=True)
class _Case:
    blob: bytes
    loads: image.FixedElfLoads
    offsets: dict[str, int]
    tohost: int
    trap: int
    guard: bool


def _case(member: composition_copy_member._Member, config: copy_service.Config, *, guard: bool) -> _Case:
    """Keep the original text and data bases, backing the service extent up by its entry granule."""
    entry = member.details["entry"]
    prefix = member.details["entry_bytes"]
    base = entry + prefix - copy_activation.SERVICE_OFFSET
    public = member.details["public_abi_addresses"]
    offsets = {name: address - entry for name, address in public.items()}
    offsets[copy_activation.CALLS[0]] = 0
    body = member.text
    if guard:
        # A one-word control goes into the leading trap fill instead of reaching the initializer.
        body = dialect.encode("cjal", [0, entry + 4], entry).to_bytes(4, "little") + body[4:]
    kernel, client = copy_switch.programs(base, offsets, body, config.generation, None, service_prefix=prefix)
    tohost = kernel.symbols["tohost"][1]
    symbols = {"_start": entry, **public}
    section = ".text.copy-service"
    blob = image.elf_bytes([
        image.FixedSection(".switcher.text", base, kernel.text, executable=True),
        image.FixedSection(".switcher.data", base + copy_activation.DATA_OFFSET, kernel.initializer, writable=True),
        image.FixedSection(".client.text", base + copy_switch.CLIENT_OFFSET, client.text, executable=True),
        image.FixedSection(section, entry, body, executable=True)],
        {"tohost": (".switcher.data", tohost),
         **{f"copy-service.{name}": (section, address) for name, address in symbols.items()}}, base)
    loads = image.read_fixed_loads(blob)
    service = loads.segments[-1]
    if service.address != entry or service.data != body or service.flags != image.PF_R | image.PF_X:
        raise ValueError("probe changed the copy-service executable")
    composition_copy._production_copy_symbols(blob, service, symbols, closed=True)
    return _Case(blob, loads, offsets, tohost, kernel.symbols["trap"][1], guard)


def _jump(records: list[str], entry: int, prefix: int, target: int, trap: int | None) -> None:
    """Demand one side-effect-free no-link jump, and the precise successor and trap population."""
    groups = list(trace.instruction_groups(records))
    pcs = [int(group[0].split()[1], 16) for group in groups]
    entered = [i for i, pc in enumerate(pcs) if entry <= pc < entry + prefix]
    exceptions = [line for line in records if line.startswith("T ")]
    if (not entered or pcs[entered[0]] != entry or pcs[entered[0] + 1:entered[0] + 2] != [target]
            or len(groups[entered[0]]) != 1
            or int(groups[entered[0]][0].split()[2], 16) != dialect.encode("cjal", [0, target], entry)):
        raise ValueError("roster entry did not jump directly without a link")
    if trap is None:
        if len(entered) != 1 or exceptions:
            raise ValueError("unexpected reentry, breakpoint or trap in copy execution")
    elif (len(entered) != 2 or target != entry + 4 or exceptions != ["T 0 3"]
          or groups[entered[1]][-1] != "T 0 3" or pcs[entered[1] + 1:entered[1] + 2] != [trap]):
        raise ValueError("roster guard did not enter the switcher trap handler")


def _execute(work: Path, simulator: Path, configuration: bytes, member: composition_copy_member._Member,
             case: _Case, config: copy_service.Config) -> tuple[dict[str, Any], bytes]:
    loads = case.loads
    code, data, client, service = loads.segments
    entries = {code.address: "copy-switcher", client.address: "copy-client", service.address: "copy-service"}
    text = image.ExecutableImage(tuple((s.address, s.data) for s in loads.segments if s.flags & image.PF_X))
    exit_code = 111 if case.guard else 0
    expected = (["the emulator process exited 1, whatever its output said", f"HTIF exit {exit_code}"]
                if case.guard else [])
    first = None
    for phase in ("capture", "replay"):
        directory = work / phase
        directory.mkdir(parents=True)
        run, drift = boot.observe_staged_image(
            simulator, directory, configuration, case.blob, entries, case.tohost, inst_limit=100000, timeout=30,
            executable=text, keep_trace=True, strict_trace=True, staging_label="copy probe inputs",
            temporary_prefix="copy-probe-")
        findings = boot.run_findings(run, {"members": [{"id": name} for name in entries.values()]})
        if drift or findings != expected or run.console or run.projection.htif_exit != exit_code:
            raise ValueError(f"{work.name} {phase}: copy probe verdict differs: {drift + findings}")
        block = boot.expected_block(run, digest_bytes(case.blob))
        raw = (directory / "trace.log").read_bytes()
        lines = raw.decode().splitlines()
        records = trace.normalize_commit(lines)
        if first is not None and first != (block, records):
            raise ValueError(f"{work.name}: capture and replay differ")
        first = block, records
    entry = service.address
    prefix = member.details["entry_bytes"]
    target = entry + 4 if case.guard else member.details["public_abi_addresses"][copy_activation.CALLS[0]]
    _jump(records, entry, prefix, target, case.trap if case.guard else None)
    memory = composition_copy_handoff._memory(data, lines)
    observed = None
    if not case.guard:
        observed = copy_switch_trace.observe(loads, case.offsets, member.text, config, lines, None, service_prefix=prefix)
        if (observed["calls"][0]["sentry"] != member.details["required_start_sentry"]
                or observed["trace_digest"] != block["trace_digest"]):
            raise ValueError("copy probe live sentry or observed trace differs")
    return ({"entry": entry, "target": target, "guard_control": case.guard, "htif_exit": exit_code,
             "capture_replayed": True, "expected": block, "observed": observed, "memory": memory,
             "log_sha256": digest_bytes(raw)}, raw)


def run(root: Path, work: Path, build: Path, build_source: Path | None, output: str) -> dict[str, Any]:
    root = root.resolve()
    destination = fixed_composition.store_path(root, output)
    if destination.exists():
        raise ValueError("copy probe requires a fresh output directory")
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"
    inputs: dict[Path, bytes] = {}
    recovered = composition_copy_member._recover(root, inputs)
    config = copy_service.configuration(root)
    profile = inputs[root / composition_copy_handoff._CONFIG]
    for name in python_dependencies.sources(root, ("tools/vos/composition_copy_probe.py",)):
        if root / name not in inputs:
            composition_copy._capture(inputs, root / name)
    sources = {path.relative_to(root).as_posix(): digest_bytes(raw) for path, raw in inputs.items()}
    receipt_sha = digest_bytes(composition_copy._capture(inputs, receipt))

    checked = cast("dict[str, Any]", shared_simulator.read(root, simulator, receipt, build_source))
    results: dict[str, Any] = {}
    files: dict[str, bytes] = {}
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="copy-member-", dir=work) as temporary:
        lower, upper = (composition_copy_member._assemble(*recovered, name) for name in ("lower", "upper"))
        if lower.text != upper.text or lower.assembly != upper.assembly:
            raise ValueError("copy member requires one artifact for both placements")
        for name, member, guard in (("lower", lower, False), ("upper", upper, False), ("guard", lower, True)):
            case = _case(member, config, guard=guard)
            results[name], raw = _execute(Path(temporary) / name, simulator, profile, member, case, config)
            files[f"{name}.elf"] = case.blob
            files[f"{name}.log.gz"] = gzip.compress(raw, mtime=0)
    summary = {"scope": "protected-copy-roster-entry-probe", "simulator_build_sha256": receipt_sha,
               "simulator_sha256": checked["artifacts"][simulator_build.ARTIFACT],
               "configuration_sha256": digest_bytes(profile), "assembly_sha256": digest_bytes(lower.assembly),
               "text_sha256": digest_bytes(lower.text), "authenticated_handoff": False,
               "production_admission": False, "full_model_acceptance": "pending", "final_target_acceptance": False}
    report = composer.canonical_bytes({"schema_version": 1, **summary, "sources": sources, "results": results})
    destination.mkdir(parents=True)
    for name, contents in files.items():
        with atomic_path(destination / name) as pending:
            pending.write_bytes(contents)
    with atomic_path(destination / "report.json") as pending:
        pending.write_bytes(report)
        if (checked != shared_simulator.read(root, simulator, receipt, build_source) or pending.read_bytes() != report
                or any((destination / name).read_bytes() != contents for name, contents in files.items())):
            raise ValueError("copy probe build or publication changed")
        composition_copy._stable(inputs)
    return {**summary, "report_sha256": digest_bytes(report),
            "cases": {name: result["expected"] for name, result in results.items()}}
