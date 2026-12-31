# SPDX-License-Identifier: Apache-2.0
"""Reconstruct the [standalone copy installation](../composer/README.md#standalone-copy-installation).

The retained trace selects the run. Rebuild the package identities and physical
loads independently, then recover the private frame, sentries and service effects.
No supplied installation or proof slot is trusted as an admission verdict.
"""

import gzip
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

from vos import (
    assembly_sources,
    boot,
    copy_activation,
    copy_authority,
    copy_package,
    copy_replay,
    copy_returns,
    copy_service,
    copy_stack,
    copy_switch,
    copy_switch_trace,
    device_registers,
    dialect,
    fixed_composition,
    holdfast_packet_caller,
    image,
    python_dependencies,
    sailbundle,
    simulator_build,
    toolenv,
    trace,
)
from vos import composition_copy as product
from vos import composition_copy_activation as activation
from vos import composition_copy_handoff as handoff
from vos import package_artifacts as cas
from vos.receipts import digest_bytes

_REPLAY: Final = "docs/implementation/retained-evidence/m71a-current-copy-replay-20261221/report.json"
_MANIFEST: Final = "d5df645d4b46e46fa01f1cdad76bb6fc5d5c2a6bc32b5f61e2f04c32ec88138e"
_SWITCHED: Final = "docs/implementation/retained-evidence/m71a-protected-copy-20261223/report.json"
_SWITCH_MANIFEST: Final = "cce67c890798ac6f9b219c411a25c9503430238728b6c459804dcf2c6fedf7e4"
_PLACEMENTS: Final = ("lower", "upper")


def _member(root: Path, inputs: dict[Path, bytes], name: str, expected: str, *, replay: str = _REPLAY) -> bytes:
    owner = (root / replay).with_name("manifest.json")
    entry = product._object(owner, inputs[owner])["files"][name]
    stored = product._capture(inputs, owner.with_name(name), entry["stored_sha256"])
    raw = gzip.decompress(stored)
    if (entry["path"] != name or len(stored) != entry["stored_bytes"] or len(raw) != entry["bytes"]
            or digest_bytes(raw) != expected or entry["sha256"] != expected):
        raise ValueError(f"retained copy replay member differs: {name}")
    return raw


# The retained recipes predate the UART source split and the assembler pin.
# The current replay requires both UART sources, the reviewed pin and its typing marker.
_COPY_MODEL_REFRESH: Final[dict[str, tuple[str | None, str]]] = {
    assembly_sources.PIN: (None, "8537e787c7b937f3ab2dd00ea0a3359d6901f0d581628f5d474e73471ed5736f"),
    "tools/cheriasm/py.typed": (None, "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b"),
    sailbundle.BUNDLE: (
        "8d302aeb02143c17d1fa9119b520460ddbe86ecfdea2ada8fca0df240f015357",
        "87dc258c4555a4c9599ccb190f317c13f1e704963cedeeb7c4984b350dbec886"),
    device_registers.DECLARATION: (
        "1faf9e9c5c90bf9c20748090408a9e22800609b8f6c519bca4d679f95c338d31",
        "32a09b40ff22d17f991064487f6cfb619a724cc968f3a9035675f2449290438c"),
    device_registers.SCHEMA: (
        "e496eb0082a4dbb29b2481ec4292099631365a2a715b8150981003b69b225016",
        "e5a8fbed06a10fab0ea7b636a8034b3018f545c77dc540eae4da318c57d7f26f"),
    device_registers.PLATFORM: (
        "4d24680034583f16387c5601380abfdf986d26929c2f378eb1dd79168a1bf503",
        "ee0d440a1598404d9b45153e8921cce3c568ed9ce7e4301cf360583ac19b40fb"),
    "model/model/sys/uart_regs.sail": (None, "88ae9c3a42a769acd6405ac00828e6fddbb88021eba56177950e17a28252d1b3"),
    "model/model/sys/uart.sail": (None, "dd449a3caa7460840a10dd31675cae41289de69eb9584fdfc7479adfe51177ad"),
}
_COPY_PYTHON_REFRESH: Final = {
    toolenv.PROJECT: ("93ba42de31dc5b6d6e59d115ef1e939ef6d3384c5e317b270fcbc824a7763d74",
                      "9e023c132aa3076179c6132a460b8bdfdb61aa1df2ad917e67aa95370c753dce"),
    toolenv.LOCK: ("9256c26902bbcfc59cb0524463256926870cf65e5ad24f9bfacd03a784766d61",
                   "c83b6f85a03ba9febb0cf69d3c72eaa505df4f3c29d87ee8e5091d65b54c20d2"),
}


def _model_changes(retained: dict[str, str], current: dict[str, str],
                   table: tuple[str, str]) -> dict[str, dict[str, str | None]]:
    """Accept the reviewed model, register and assembler transition only as a unit."""
    before = {name: retained[name] for name in _COPY_MODEL_REFRESH if name in retained}
    after = {name: current[name] for name in _COPY_MODEL_REFRESH if name in current}
    if before == after and table[0] == table[1]:
        return {}
    if (before != {name: old for name, (old, _) in _COPY_MODEL_REFRESH.items() if old is not None}
            or after != {name: new for name, (_, new) in _COPY_MODEL_REFRESH.items()}
            or table != product.COPY_DIALECT_REFRESH):
        raise ValueError("copy model, MMIO or dialect differs from the lowering and reviewed refresh")
    before[dialect.TABLE_PATH], after[dialect.TABLE_PATH] = table
    return {name: {"retained": before.get(name), "current": after[name]} for name in after}


def _python_changes(retained: dict[str, str], current: dict[str, str]) -> dict[str, dict[str, str]]:
    """Check the manifest and lock together when reconstructing a retained installation."""
    if any(name not in retained or name not in current for name in _COPY_PYTHON_REFRESH):
        raise ValueError("missing copy Python manifest or lock")
    pairs = {name: (retained[name], current[name]) for name in _COPY_PYTHON_REFRESH}
    if all(old == new for old, new in pairs.values()):
        return {}
    if pairs != _COPY_PYTHON_REFRESH:
        raise ValueError("copy Python manifest or lock differs from the lowering and reviewed refresh")
    return {name: {"retained": old, "current": new} for name, (old, new) in pairs.items()}


def _sources(root: Path, inputs: dict[Path, bytes], record: dict[str, Any], scratch: Path) -> dict[str, Any]:
    """Require identical recipe outputs even when a Python helper changed since lowering."""
    before = record["source_record"]
    captured = copy_package._capture(root)
    current: dict[str, Any] = copy_package._record(captured, copy_package._outputs(captured, scratch))
    copy_package._stable(root, captured, verify_closure=True)
    inputs.update((root / name, raw) for name, raw in captured.items())
    retained = before["sources"]
    now = current["sources"]
    assembly = record["target_record"]["assembly_observation"]
    table = product._capture(inputs, root / dialect.TABLE_PATH)
    changes = _model_changes(retained, now, (assembly["dialect_table_sha256"], digest_bytes(table)))
    dependencies = _python_changes(retained, now)
    drift = {name: now.get(name) for name in sorted(retained.keys() | now.keys())
             if name not in _COPY_MODEL_REFRESH and name not in dependencies and retained.get(name) != now.get(name)}
    if (any(not name.endswith(".py") for name in drift)
            or cas.canonical({**current, "sources": retained}) != cas.canonical(before)):
        raise ValueError("copy source, declaration, adapter or prepared output differs from the lowering")
    if dialect._load(root) != dialect.TABLE:
        raise ValueError("loaded dialect table differs from the captured copy assembler input")
    helpers = (*python_dependencies.sources(root, ("tools/vos/composition_copy_install.py",)),
               *assembly_sources.PACKAGE_DATA)
    observer: dict[str, str] = {}
    schemas = (path.relative_to(root).as_posix() for path in (cas.SCHEMA, fixed_composition.SCHEMA))
    for name in (*helpers, *schemas):
        path = root / name
        observer[name] = digest_bytes(inputs[path] if path in inputs else product._capture(inputs, path))
    return {"source_record_sha256": digest_bytes(copy_package._encoded(current)),
            "changed_model_inputs": changes, "changed_python_dependencies": dependencies,
            "changed_python_helpers": drift, "observer_sources": observer}


def _handover(controller: copy_activation.Controller, loads: image.FixedElfLoads,
              frame: activation._Grant, grants: copy_authority.Grants, lines: list[str]) -> dict[str, Any]:
    """Separate construction authority from the observed post-clear caller state."""
    caller, _, service = loads.segments
    start = controller.symbols["activation"][1]
    trap = controller.symbols["trap"][1]
    entry = activation._Grant(caller.address, len(caller.data), 13, start)
    handler = activation._Grant(caller.address, len(caller.data), 13, trap)
    special = [f"S {dialect.SCRS['mtdc']} 1 {frame.bits():016X}",
               f"S {dialect.SCRS['mepcc']} 0 0000000000000000",
               f"S {dialect.SCRS['mtcc']} 1 {handler.bits():016X}"]
    registers: copy_authority.Registers = {}
    observed: list[str] = []
    bound = False
    stack = grants["service_stack"]
    stack_start = stack.bits()
    clear = {
        start - 12: [f"X {reg} 0 0000000000000000" for reg in range(1, 16) if reg != 7],
        start - 8: [f"X {reg} 0 0000000000000000" for reg in range(16, 32)],
        start - 4: [],
    }
    allowed = {frame.bits(), *(grant.bits() for grant in grants.values())}
    for group in trace.instruction_groups(trace.iter_commit(lines)):
        _, location, insn = group[0].split()
        pc = int(location, 16)
        if pc >= service.address:
            continue
        if pc == start:
            expected = dict.fromkeys(range(1, 32), (0, 0))
            expected[7] = (1, entry.bits())
            if bound or clear or registers != expected or observed != special:
                raise ValueError("bootstrap register clear, frame or trap authority differs")
            bound = True
        if pc in clear and group[1:] != clear.pop(pc):
            raise ValueError("bootstrap root clear differs")
        if pc == start - 4 and int(insn, 16) != dialect.encode("cjalr", [0, 7, 0], pc):
            raise ValueError("bootstrap did not transfer through the bounded caller entry")
        for line in group[1:]:
            if line.startswith("S "):
                if not bound:
                    observed.append(line)
                elif line not in (f"S {dialect.SCRS['mtdc']} 0 0000000000000000", special[1]):
                    raise ValueError("caller replaced special authority after activation")
            if not line.startswith("X "):
                continue
            _, reg, tag, raw = line.split()
            bits = int(raw, 16)
            if not bound:
                registers[int(reg)] = int(tag), bits
            elif (tag == "1" and bits not in allowed and not stack_start <= bits <= stack_start + stack.size
                  and (reg != "1" or int(insn, 16) != dialect.encode("cjalr", [1, 1, 0], pc))):
                # The call replaces the forward sentry with the exact backward link
                # validated by the [activation reader](composition_copy_activation.py#observe_isolated).
                raise ValueError("caller received undeclared tagged authority after activation")
    if not bound:
        raise ValueError("missing copy activation boundary")
    return {"entry": entry.describe(), "trap": handler.describe(), "mtdc": frame.describe(),
            "mepcc": None, "tagged_registers": {"c7": entry.bits()}}


def _observe(case: copy_replay._Case, selected: copy_replay._Product, config: copy_service.Config,
             row: dict[str, Any], raw: bytes, controller: copy_activation.Controller) -> dict[str, Any]:
    lines = raw.decode().splitlines()
    observed = copy_replay._observe(selected, case, lines)
    if cas.canonical(observed) != cas.canonical({key: row[key] for key in observed}):
        raise ValueError(f"{case.name}: replay observations or memory differ")
    status = 0 if case.fault is None else 156
    for phase in ("capture", "replay"):
        verdict = row[phase]
        if (verdict["htif_exit"] != status or verdict["records"] != row["replay"]["records"]
                or verdict["refreshed"] is not (phase == "capture" and case.fault is None)
                or verdict["findings"] != ([] if case.fault is None else copy_replay._FAULT_FINDINGS)):
            raise ValueError(f"{case.name}: retained {phase} verdict differs")
    if digest_bytes(raw) != row["replay"]["log_sha256"]:
        raise ValueError(f"{case.name}: replay identity differs")
    _, data, service = case.loads.segments
    frame, grants = activation._private_grants(data, service, selected.offsets)
    boundary = _handover(controller, case.loads, frame, grants, lines)
    calls = copy_authority._calls(case.loads, selected.offsets, config, lines, fault=case.fault)
    activation_record = observed["observed"]
    for call, transfer in zip(calls, activation_record["calls"], strict=True):
        if (call["entry"] != transfer["entry"] or call["call_pc"] != transfer["caller_pc"]
                or call["sentry"]["cursor"] != transfer["pc"]):
            raise ValueError(f"{case.name}: observed call and transfer disagree")
        call.update(transfer)
    return {"trace": {"path": Path(_REPLAY).with_name(f"{case.name}.log.gz").as_posix(),
                      "sha256": digest_bytes(raw)},
            "htif_exit": status, "handover": boundary, "calls": calls, "memory": observed["memory"],
            "stack_scrub_bytes": activation_record["stack_scrub_bytes"],
            "frame_scrub_bytes": activation_record["frame_scrub_bytes"]}


def _protected(case: copy_replay._Case, selected: copy_replay._Product, row: dict[str, Any],
               raw: bytes, kernel: copy_activation.Controller) -> dict[str, Any]:
    """Validate all retired words, the process disposition and the complete protected transfer history."""
    lines = raw.decode().splitlines()
    text = image.ExecutableImage(tuple((s.address, s.data) for s in case.loads.segments if s.flags & image.PF_X))
    entries = {p["entry"]: p["package_id"] for p in case.binding["packages"]}
    projection = boot.project(lines, entries, case.binding["tohost"], image_word=text.word, strict_trace=True)
    status = copy_switch.FAILURE if case.fault is not None else 0
    roster: dict[str, object] = {"members": [{"id": member} for member in entries.values()]}
    if (projection.instruction_findings or projection.trace_finding is not None
            or boot.boot_order(projection.events, roster)
            or projection.console or projection.htif_exit != status or boot.verdict_code(projection.verdict) != status):
        raise ValueError(f"{case.name}: protected boot trace, entry order or physical instruction differs")
    for phase in ("capture", "replay"):
        verdict = row[phase]
        if (verdict["records"] != projection.records or verdict["htif_exit"] != status
                or verdict["refreshed"] is not (phase == "capture" and status == 0)
                or verdict["findings"] != (copy_replay._failure(status) if status else [])):
            raise ValueError(f"{case.name}: protected {phase} verdict differs")
    checked = copy_replay._observe(selected, case, lines)
    observed = checked["observed"]
    if (projection.trace_digest != observed["trace_digest"]
            or cas.canonical(checked) != cas.canonical({key: row[key] for key in checked})):
        raise ValueError(f"{case.name}: protected replay observations differ")
    code, data, _, service = case.loads.segments
    frame, grants = activation._private_grants(data, service, selected.offsets)
    private = observed["protected_state"]["base"]
    imports: dict[str, dict[str, int]] = {}
    for i, label in enumerate(("done", "edge_0", "edge_1", "edge_2")):
        imports[label] = {"address": frame.base + 48 + 8 * i, "entry": kernel.symbols[label][1],
                          "packed": copy_switch_trace._import(kernel, label)}
    slots = {name: {"address": frame.base + i * 8, **grants[name].describe()}
             for i, name in enumerate(("ring", "payload", "destination", "signal", "length", "request"))}
    for i, name in enumerate(("service_stack", "client_stack", "tohost", *copy_activation.CALLS)):
        grant = frame if name == "client_stack" else grants[name]
        slots[name] = {"address": private + 24 + 8 * i, **grant.describe()}
    for call in observed["calls"]:
        link = activation._Grant(code.address, len(code.data), 13, call["call_pc"] + 4,
                                 holdfast_packet_caller._BACKWARD)
        call.update(caller_pc=call["call_pc"], link=link.describe())
    return {**observed, "memory": checked["memory"], "htif_exit": status, "slots": slots,
            "imports": imports, "retired": projection.retired,
            "trace": {"path": Path(_SWITCHED).with_name(f"{case.name}.log.gz").as_posix(),
                      "sha256": digest_bytes(raw)}}


def _layouts(root: Path, scratch: Path, inputs: dict[Path, bytes], selected: copy_replay._Product,
             report: dict[str, Any], traces: dict[str, bytes], *, switched: bool = False) -> tuple[dict[str, Any], bytes]:
    """Rebuild the original fixed artifacts in a private store, including the fault controls."""
    profile = scratch / handoff._CONFIG
    profile.parent.mkdir(parents=True)
    profile.write_bytes(inputs[root / handoff._CONFIG])
    config = copy_service.configuration(root)
    image_path = report["results"]["lower"]["composition"]["image"]["path"]
    destination = fixed_composition.store_path(scratch, Path(image_path).parent.parent.as_posix())
    context = copy_replay._context(report["simulator_build_sha256"])
    layouts: dict[str, Any] = {}
    codes: dict[str, bytes] = {}
    identities: dict[str | None, str] = {}
    controls = copy_switch.CONTROLS if switched else copy_activation.CALLS
    replay = _SWITCHED if switched else _REPLAY
    expected = set(_PLACEMENTS) | {f"{name}-{control}" for name in _PLACEMENTS for control in controls}
    if set(report["results"]) != expected:
        raise ValueError("incomplete or extra copy campaign results")
    for name in _PLACEMENTS:
        original = selected.record["layouts"][name]
        controller = None if switched else copy_activation.controller(
            original["entry"], selected.offsets, selected.body, config.generation)
        for fault in (None, *controls):
            case = copy_replay._compose(scratch, destination, selected, context, name, fault, switched=switched)
            row = report["results"][case.name]
            if cas.canonical(case.binding) != cas.canonical(row["composition"]):
                raise ValueError(f"{case.name}: reconstructed fixed composition differs")
            owner, *clients, member = case.binding["packages"]
            artifact = member["artifact"]
            key = None if switched else fault
            if identities.setdefault(key, artifact) != artifact or len(set(identities.values())) != len(identities):
                raise ValueError("translated copy artifact differs or a control aliases the original")
            raw = _member(root, inputs, case.name + ".log.gz", row["replay"]["log_sha256"], replay=replay)
            if controller is None:
                kernel, _ = copy_switch.programs(original["entry"], selected.offsets, selected.body, config.generation, fault)
                observations = _protected(case, selected, row, raw, kernel)
                observations.update(switcher=owner, client=clients[0])
            else:
                observations = _observe(case, selected, config, row, raw, controller)
            if fault is not None:
                layouts[name]["terminal_controls"][fault] = {
                    "artifact": artifact, "image_sha256": case.binding["image"]["sha256"], **observations}
                continue
            traces[name] = raw
            data, service = case.loads.segments[1], case.loads.segments[-1]
            frame, grants = activation._private_grants(data, service, selected.offsets)
            loads = [{"base": s.address, "bytes": len(s.data), "flags": s.flags,
                      "sha256": digest_bytes(s.data)} for s in case.loads.segments]
            if (loads[-1] != original["loads"][-1] or member["exports"] != original["public_abi_addresses"]
                    or member["entry"] != grants[copy_activation.CALLS[0]].cursor):
                raise ValueError(f"{name}: copy layout, exports or initial wiring differ from the handoff")
            codes[name] = service.data
            layouts[name] = {
                "image_sha256": case.binding["image"]["sha256"], "recipe_sha256": case.binding["recipe_sha256"],
                "artifact": artifact, "entry": member["entry"], "service_base": service.address,
                "public_abi_addresses": member["exports"], "loads": loads, **observations, "terminal_controls": {}}
            if not switched:
                slots = {role: {"address": frame.base + i * 8, **grant.describe()}
                         for i, (role, grant) in enumerate(grants.items())}
                if loads != original["loads"] or frame.describe() != original["private_frame"] or slots != original["slots"]:
                    raise ValueError(f"{name}: copy layout, exports or initial wiring differ from the handoff")
                layouts[name].update(activation_caller=owner, private_frame=frame.describe(), slots=slots)
    if len(set(codes.values())) != 1:
        raise ValueError("copy code object changed across placements")
    return layouts, codes["lower"]


def _candidate(root: Path, inputs: dict[Path, bytes], traces: dict[str, bytes], *,
               switched: bool = False) -> dict[str, Any]:
    selected = copy_replay._load(root, inputs)
    if switched:
        report, replay = product._retained_report(root, inputs, _SWITCHED, _SWITCH_MANIFEST)
        directory = Path(_SWITCHED).parent
        current, reference = product._retained_report(root, inputs, (directory / "handoff.json").as_posix(),
                                                      _SWITCH_MANIFEST)
        build, build_ref = product._retained_report(root, inputs, (directory / "build.json").as_posix(),
                                                    _SWITCH_MANIFEST)
        scope = "protected-copy-fixture"
        target = current["target_record"]
        if (report["handoff"]["sha256"] != reference["sha256"]
                or report["simulator_build_sha256"] != build_ref["sha256"]
                or target["source_record_sha256"] != digest_bytes(copy_package._encoded(current["source_record"]))
                or any(current[key] != selected.record[key] for key in (
                    "generation", "layouts", "compiler_qualification", "execution_reference", "service_words"))
                or any(target[key] != selected.record["target_record"][key] for key in (
                    "compiler_provenance", "compiler_inputs_sha256", "assembly_observation", "assembly_sha256"))):
            raise ValueError("protected copy lowering differs from the qualified service")
        selected = replace(selected, reference=reference, record=current)
    else:
        report, replay = product._retained_report(root, inputs, _REPLAY, _MANIFEST)
        build_raw = _member(root, inputs, "build.json.gz", report["simulator_build_sha256"])
        build = product._object(Path("build.json"), build_raw)
        scope = "fixed-copy-fixture"
        if report["handoff"] != selected.reference:
            raise ValueError("retained copy handoff identity differs")
    if (report["scope"] != scope
            or report["configuration_sha256"] != selected.record["source_record"]["sources"][handoff._CONFIG]
            or build["identity"]["profile_sha256"] != report["configuration_sha256"]
            or build["artifacts"][simulator_build.ARTIFACT] != report["simulator_sha256"]
            or build["passed"] is not True or build["inputs_unchanged"] is not True
            or build["full_model_acceptance"] != "pending" or report["production_admission"] is not False):
        raise ValueError("retained replay, simulator or qualified copy handoff identity differs")
    with tempfile.TemporaryDirectory(prefix="copy-install-") as temporary:
        scratch = Path(temporary).resolve()
        preparation = _sources(root, inputs, selected.record, scratch / "sources")
        layouts, code = _layouts(root, scratch, inputs, selected, report, traces, switched=switched)
    result: dict[str, Any] = {
        "schema_version": 1, "kind": "protected-copy-installation" if switched else "standalone-copy-installation",
        "member": "copy-service",
        "generation": selected.generation, "handoff": selected.reference, "replay": replay,
        "simulator_sha256": report["simulator_sha256"], "simulator_build_sha256": report["simulator_build_sha256"],
        "configuration_sha256": report["configuration_sha256"], "source_record": selected.record["source_record"],
        "target_record": selected.record["target_record"], "current_preparation": preparation,
        "compiler_qualification": selected.record["compiler_qualification"],
        "service_words": selected.record["service_words"], "public_entry_offsets": selected.offsets,
        "code": {"hex": code.hex(), "sha256": digest_bytes(code), "bytes": len(code)},
        "initializer": {"hex": "", "sha256": digest_bytes(b""), "bytes": 0}, "rodata": [],
        "layouts": layouts, "fresh_execution": False, "fresh_lowering": False,
        "installed_switcher": "depth-one-fixture" if switched else None,
        "authenticated_handoff": False, "machine_snapshot": False,
        "production_admission": False, "final_target_acceptance": False}
    allowance = min(layout["slots"]["service_stack"]["bytes"] for layout in layouts.values())
    result["stack"] = copy_stack.inspect(code, result["service_words"], selected.offsets, allowance)
    for layout in layouts.values():
        for case in (layout, *layout["terminal_controls"].values()):
            for call in case["calls"]:
                if (call["outcome"] == "return"
                        and call["stack_displacement_bytes"] > result["stack"]["entry_bytes"][call["entry"]]):
                    raise ValueError("observed copy stack displacement exceeds the direct-call bound")
    result["return_rights"] = copy_returns.analyze(result, traces)
    if result["return_rights"]["stack_bounds_bytes"] != result["stack"]["entry_bytes"]:
        raise ValueError("copy return contexts and routine stack analysis disagree on entry bounds")
    return result


def candidate(root: Path, *, switched: bool = False) -> dict[str, Any]:
    """Return a byte-bearing export only after every control and the final input check pass."""
    inputs: dict[Path, bytes] = {}
    result = _candidate(root.resolve(), inputs, {}, switched=switched)
    product._stable(inputs)
    return result


def check(root: Path, record: dict[str, Any], *, switched: bool = False) -> None:
    """Require the complete regenerated candidate, including negative verdicts."""
    if cas.canonical(record) != cas.canonical(candidate(root, switched=switched)):
        raise ValueError("submitted copy installation differs from reconstructed evidence")


def export(root: Path, *, output: str | None, existing: str | None, switched: bool = False) -> dict[str, Any]:
    """Check a canonical report, publish it atomically, or print the checked identities only."""
    root = root.resolve()
    if output is not None and existing is not None:
        raise ValueError("select either publication or checking")
    inputs: dict[Path, bytes] = {}
    prior = None if existing is None else product._capture(inputs, fixed_composition.store_path(root, existing))
    result = _candidate(root, inputs, {}, switched=switched)
    raw = cas.canonical(result)
    if prior is not None and prior != raw:
        raise ValueError("copy installation report differs from canonical reconstruction")
    if output is not None:
        product._publish_code(root, output, raw, inputs)
    else:
        product._stable(inputs)
    return {"report_sha256": digest_bytes(raw), "code_sha256": result["code"]["sha256"],
            "layouts": {name: layout["image_sha256"] for name, layout in result["layouts"].items()},
            "entry_stack_bytes": result["stack"]["entry_bytes"],
            "return_rights": result["return_rights"],
            "changed_model_inputs": result["current_preparation"]["changed_model_inputs"],
            "changed_python_dependencies": result["current_preparation"]["changed_python_dependencies"],
            "changed_python_helpers": result["current_preparation"]["changed_python_helpers"],
            "authenticated_handoff": False, "production_admission": False}
