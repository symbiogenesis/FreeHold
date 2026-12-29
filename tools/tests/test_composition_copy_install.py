# SPDX-License-Identifier: Apache-2.0
"""Check complete installation records from both physical copy-service placements."""

import gzip
import json
import tempfile
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_copy_replay import _CONTEXT, _fixture
from vos import (
    assembly_sources,
    copy_activation,
    copy_replay,
    copy_stack,
    copy_switch,
    device_registers,
    dialect,
    image,
    sailbundle,
    toolenv,
)
from vos import composition_copy as product
from vos import composition_copy_activation as activation
from vos import composition_copy_handoff as handoff
from vos import composition_copy_install as install
from vos import package_artifacts as cas
from vos.receipts import digest_bytes

_MODEL_SOURCES = (
    assembly_sources.PIN, "tools/cheriasm/py.typed", sailbundle.BUNDLE,
    device_registers.DECLARATION, device_registers.SCHEMA, device_registers.PLATFORM,
    "model/model/sys/uart.sail", "model/model/sys/uart_regs.sail",
)


def _check_model_report(record: dict[str, Any]) -> None:
    retained = record["source_record"]["sources"]
    expected = {name: {"retained": retained.get(name), "current": digest_bytes((TOOLS.parent / name).read_bytes())}
                for name in _MODEL_SOURCES}
    expected[dialect.TABLE_PATH] = {
        "retained": record["target_record"]["assembly_observation"]["dialect_table_sha256"],
        "current": digest_bytes((TOOLS.parent / dialect.TABLE_PATH).read_bytes())}
    preparation = record["current_preparation"]
    ensure(set(assembly_sources.PACKAGE_DATA) <= preparation["observer_sources"].keys(),
           "the installation observer must bind the CheriAsm pin and typing marker")
    ensure(preparation["changed_model_inputs"] == expected
           and all(name.endswith(".py") for name in preparation["changed_python_helpers"]),
           "preserve the exact lowering and current model, MMIO and assembler input populations")


def _campaign() -> None:
    root = TOOLS.parent
    record = install.candidate(root)
    code = bytes.fromhex(record["code"]["hex"])
    ensure(record["code"]["sha256"] == digest_bytes(code)
           and len(code) == 4 * len(record["service_words"]["opcodes_by_word"])
           and record["initializer"]["bytes"] == 0 and record["rodata"] == [], "complete service object")
    ensure(not record["production_admission"] and not record["authenticated_handoff"]
           and not record["fresh_execution"] and not record["fresh_lowering"]
           and record["installed_switcher"] is None, "wrong installation claim")
    preparation = record["current_preparation"]
    _check_model_report(record)
    dependencies = {name: {"retained": record["source_record"]["sources"][name],
                           "current": digest_bytes((root / name).read_bytes())}
                    for name in (toolenv.PROJECT, toolenv.LOCK)}
    ensure(preparation["changed_python_dependencies"] == dependencies,
           "preserve both the historical and current Python package identities")
    layouts = record["layouts"]
    rights = record["return_rights"]
    ensure(rights["stack_bounds_bytes"] == record["stack"]["entry_bytes"]
           and set(rights["observations"]) == set(layouts)
           and all(row["link_spills"] == row["link_reloads"] > 0 for row in rights["observations"].values()),
           "return contexts agree with entry bounds and both replay traces")
    ensure(set(layouts) == {"lower", "upper"} and layouts["lower"]["artifact"] == layouts["upper"]["artifact"]
           and layouts["lower"]["image_sha256"] != layouts["upper"]["image_sha256"], "fixed package translation")
    for row in layouts.values():
        ensure(row["loads"][-1] == {"base": row["service_base"], "bytes": len(code),
                                    "flags": image.PF_R | image.PF_X, "sha256": digest_bytes(code)},
               "exact RX mapping")
        ensure(row["public_abi_addresses"] == {name: row["service_base"] + offset
                                               for name, offset in record["public_entry_offsets"].items()},
               "all public entries, including uncalled entries")
        ensure(row["handover"]["mtdc"] == row["private_frame"]
               and set(row["handover"]["tagged_registers"]) == {"c7"}, "bounded post-bootstrap caller")
        ensure(tuple(call["entry"] for call in row["calls"]) == copy_activation.CALLS
               and all(call["outcome"] == "return" for call in row["calls"]), "all calls completed")
        for index, name in enumerate(copy_activation.CALLS):
            call = row["calls"][index]
            ensure(call["sentry"]["packed"] == row["slots"][name]["packed"]
                   and call["entry_state"]["tagged_slots"] == 0 and call["peak_state"]["paths"]
                   and 0 < call["stack_displacement_bytes"] <= record["stack"]["entry_bytes"][name]
                   and call["link"]["cursor"] == call["resume_pc"], "actual call linkage")
            control = row["terminal_controls"][name]
            ensure(control["artifact"] != row["artifact"] and control["htif_exit"] == 156
                   and control["calls"][:-1] == row["calls"][:index]
                   and control["calls"][-1]["entry"] == name and control["calls"][-1]["outcome"] == "trap"
                   and not control["calls"][-1]["public_effects"], "preserve the exact prefix before a trap")
    # Hold the independently computed result fixed to isolate the comparison from replay cost.
    with patch.object(install, "candidate", return_value=record):
        encoded = cas.canonical(record)
        install.check(root, json.loads(encoded))
        for member in ("code", "abi", "slot", "caller", "cleanup", "admission"):
            changed = json.loads(encoded)
            layout = changed["layouts"]["upper"]
            if member == "code":
                substitute = code[:-4] + bytes(4)
                changed["code"].update(hex=substitute.hex(), sha256=digest_bytes(substitute))
                layout["loads"][-1]["sha256"] = digest_bytes(substitute)
            elif member == "abi":
                layout["public_abi_addresses"]["vos_copy_poll"] += 4
            elif member == "slot":
                layout["slots"]["ring"]["address"] += 8
            elif member == "caller":
                layout["handover"]["trap"]["bytes"] *= 2
            elif member == "cleanup":
                del layout["terminal_controls"]["vos_copy_take"]
            else:
                changed["production_admission"] = 0
            _refused(partial(install.check, root, changed), "reconstructed evidence")
    with (tempfile.TemporaryDirectory(prefix="copy-install-roundtrip-") as temporary,
          patch.object(install, "_candidate", return_value=record)):
        scratch = Path(temporary).resolve()
        relative = "out/installed.json"
        written = install.export(scratch, output=relative, existing=None)
        checked = install.export(scratch, output=None, existing=relative)
        ensure(written == checked and checked["changed_python_dependencies"] == dependencies
               and (scratch / relative).read_bytes() == encoded
               and checked["report_sha256"] == digest_bytes(encoded), "canonical output round-trip")


def _transfers() -> None:
    root = TOOLS.parent
    product = copy_replay._load(root, {})
    loads = image.read_fixed_loads(gzip.decompress((root / handoff._CLEANUP).with_name("success.elf.gz").read_bytes()))
    controller = copy_activation.controller(loads.entry, product.offsets, product.body, product.generation)
    frame, grants = activation._private_grants(loads.segments[1], loads.segments[2], product.offsets)
    lines = gzip.decompress((root / install._REPLAY).with_name("lower.log.gz").read_bytes()).decode().splitlines()
    run = partial(install._handover, controller, loads, frame, grants)
    # Preserve the later service calls and the actual program words while altering bootstrap authority.
    clear = lines.index("X 4 0 0000000000000000")
    trap = next(i for i, line in enumerate(lines) if line.startswith("S 28 "))
    bind = lines.index(f"X 31 1 {frame.bits():016X}", clear)
    for index, replacement, reason in (
            (clear, "X 4 1 C800000000000000", "root clear"),
            (trap, "S 28 1 E800000080000000", "trap authority"),
            (bind, "S 28 1 E800000080000000", "replaced special authority"),
            (bind, "X 31 1 C800000000000000", "undeclared tagged authority")):
        _refused(partial(run, [*lines[:index], replacement, *lines[index + 1:]]), reason)


def _stack() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    original = product.record["layouts"]["lower"]
    code = copy_activation.padded(product.body, original["loads"][-1]["base"])
    inventory = product.record["service_words"]
    entries = product.offsets
    analysis = copy_stack.inspect(code, inventory, entries, original["slots"]["service_stack"]["bytes"])
    peaks = analysis["entry_bytes"]
    ensure(set(peaks) == set(entries) and peaks["vos_copy_submit_batch"] > peaks["vos_copy_submit"]
           and peaks["vos_copy_notify"] == 0 and analysis["body_words"] * 4 == len(product.body),
           "cover nested adapter calls, leaf entries and every body word")
    floor = max(peaks.values())
    ensure(copy_stack.inspect(code, inventory, entries, floor)["entry_bytes"] == peaks, "exact stack fit")
    _refused(partial(copy_stack.inspect, code, inventory, entries, floor - 1), "smaller than")
    submit = entries["vos_copy_submit"]
    first = entries["vos_copy_init_generation"]
    batch = entries["vos_copy_submit_batch"]
    nested, = (edge["from"] for edge in analysis["calls"] if edge["to"] == submit)
    for pc, name, args, reason in (
            (submit + 4, "cincoffsetimm", [2, 2, -8], "invalid copy frame"),
            (submit + 8, "sc", [1, 8, 2], "saved pair"),
            (submit + 16, "sc", [10, 8, 2], "overwrite saved pair"),
            (first, "beq", [11, 0, len(product.body)], "leaves its routine"),
            (nested, "cjal", [1, batch], "earlier routine"),
            (nested, "cjal", [1, submit + 4], "earlier routine"),
            (len(product.body) - 4, "cjalr", [0, 2, 0], "non-return"),
            (len(product.body), "addi", [0, 0, 0], "opcode differs")):
        word = dialect.encode(name, args, pc)
        changed = code[:pc] + word.to_bytes(4, "little") + code[pc + 4:]
        _refused(partial(copy_stack.inspect, changed, inventory, entries, floor), reason)


def _model_inputs() -> None:
    record = copy_replay._load(TOOLS.parent, {}).record
    before = record["source_record"]["sources"]
    after = {name: digest_bytes((TOOLS.parent / name).read_bytes()) for name in _MODEL_SOURCES}
    target = record["target_record"]["assembly_observation"]
    table = target["dialect_table_sha256"], digest_bytes((TOOLS.parent / dialect.TABLE_PATH).read_bytes())
    ensure(not install._model_changes(before, before, (table[0], table[0])), "unchanged inputs")
    reason = "differs from the lowering"
    for pair in ((table[0], table[0]), ("0" * 64, table[1]), (table[0], "0" * 64)):
        _refused(partial(install._model_changes, before, after, pair), reason)
    _refused(partial(install._model_changes, before, before, table), reason)
    _refused(partial(install._model_changes, after, before, table), reason)
    for name in _MODEL_SOURCES:
        missing = {key: value for key, value in after.items() if key != name}
        _refused(partial(install._model_changes, before, missing, table), reason)
        _refused(partial(install._model_changes, before, {**after, name: "0" * 64}, table), reason)
        _refused(partial(install._model_changes, {**before, name: after[name]}, after, table), reason)
        if name in before:
            _refused(partial(install._model_changes, before, {**after, name: before[name]}, table), reason)
    refreshed = {**target, "dialect_table_sha256": table[1]}
    ensure(product.same_copy_assembly(target, refreshed), "reviewed assembler refresh refused")
    ensure(not product.same_copy_assembly(refreshed, target)
           and not product.same_copy_assembly({}, {})
           and not product.same_copy_assembly(target, {**refreshed, "instructions": 0})
           and not product.same_copy_assembly(target, {**refreshed, "sections": {}})
           and not product.same_copy_assembly(target, {**refreshed, "dialect_table_sha256": "0" * 64}),
           "unreviewed assembler or changed emission accepted")


def _python_inputs() -> None:
    before = copy_replay._load(TOOLS.parent, {}).record["source_record"]["sources"]
    after = {name: digest_bytes((TOOLS.parent / name).read_bytes()) for name in (toolenv.PROJECT, toolenv.LOCK)}
    ensure(not install._python_changes(before, before), "unchanged Python inputs")
    _refused(partial(install._python_changes, after, before), "differs from the lowering")
    for name, current in after.items():
        _refused(partial(install._python_changes, before, {**after, name: before[name]}), "differs from the lowering")
        _refused(partial(install._python_changes, before, {**after, name: "0" * 64}), "differs from the lowering")
        _refused(partial(install._python_changes, {**before, name: "0" * 64}, after), "differs from the lowering")
        _refused(partial(install._python_changes, before, {name: current}), "missing copy Python")


def _sources() -> None:
    root = TOOLS.parent
    selected = copy_replay._load(root, {})
    source = selected.record["source_record"]
    with tempfile.TemporaryDirectory(prefix="copy-install-sources-") as scratch:
        for key, name in (("sources", handoff._CONFIG), ("sources", dialect.TABLE_PATH),
                          ("outputs", "include/copy_service_config.h"), ("outputs", "src/notification_target.s")):
            stale = {**source, key: {**source[key], name: "0" * 64}}
            record = {**selected.record, "source_record": stale}
            _refused(partial(install._sources, root, {}, record, Path(scratch) / name), "differs from the lowering")


def _publication() -> None:
    with tempfile.TemporaryDirectory(prefix="copy-install-publication-") as folder:
        root = Path(folder).resolve()
        source = root / "retained"
        source.write_bytes(b"original")
        prior = root / "out/report.json"
        prior.parent.mkdir()
        prior.write_bytes(b"preserve me")

        def change(_root: Path, inputs: dict[Path, bytes], _traces: dict[str, bytes], *, switched: bool) -> dict[str, Any]:
            ensure(not switched, "unexpected installation mode")
            inputs[source] = source.read_bytes()
            source.write_bytes(b"changed")
            return {}

        with patch.object(install, "_candidate", side_effect=change):
            _refused(partial(install.export, root, output="out/report.json", existing=None), "changed during export")
        ensure(prior.read_bytes() == b"preserve me", "source drift replaced useful prior record")
        with patch.object(install, "_candidate", return_value={}):
            _refused(partial(install.export, root, output=None, existing="out/report.json"), "canonical reconstruction")
            _refused(partial(install.export, root, output="report.json", existing=None), "under out")


def _protected_install() -> None:
    root = TOOLS.parent
    record = install.candidate(root, switched=True)
    _check_model_report(record)
    layouts = record["layouts"]
    ensure(record["installed_switcher"] == "depth-one-fixture" and not record["authenticated_handoff"]
           and not record["production_admission"] and not record["fresh_execution"], "protected fixture scope")
    ensure(len({layout["artifact"] for layout in layouts.values()}) == 1, "same service at both placements")
    for name, layout in layouts.items():
        links = record["return_rights"]["observations"][name]
        ensure(layout["client_returns"] == len(copy_activation.CALLS)
               and links["link_spills"] == links["link_reloads"] > 0, "nested return links")
        ensure(set(layout["terminal_controls"]) == set(copy_switch.CONTROLS)
               and all(fault["htif_exit"] == copy_switch.FAILURE and fault["artifact"] == layout["artifact"]
                       for fault in layout["terminal_controls"].values()), "all refusals use the real service")
        for index, entry in enumerate(copy_activation.CALLS):
            edge = layout["imports"][f"edge_{index}"]
            slot = layout["slots"][entry]
            ensure(edge["address"] == layout["client_stack"]["base"] + 56 + index * 8
                   and edge["packed"] != slot["packed"] and slot["address"] == (
                       layout["protected_state"]["base"] + 48 + index * 8), "client imports and kernel grants")
    changed = json.loads(cas.canonical(record))
    layout = changed["layouts"]["lower"]
    layout["imports"]["edge_0"]["packed"] = layout["slots"][copy_activation.CALLS[0]]["packed"]
    with patch.object(install, "candidate", return_value=record):
        _refused(partial(install.check, root, changed, switched=True), "reconstructed evidence")
    report = root / install._SWITCHED
    row = json.loads(report.read_bytes())["results"]["lower"]
    selected = copy_replay._load(root, {})
    with tempfile.TemporaryDirectory(prefix="copy-protected-install-") as directory:
        scratch = Path(directory).resolve()
        case = copy_replay._compose(scratch, _fixture(scratch), selected, _CONTEXT, "lower", None, switched=True)
        kernel, _ = copy_switch.programs(case.loads.entry, selected.offsets, selected.body, selected.generation, None)
        lines = gzip.decompress(report.with_name("lower.log.gz").read_bytes()).splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if line.startswith(b"I "))
        lines[index] = lines[index].rsplit(b" ", 1)[0] + b" FFFFFFFF\n"
        _refused(partial(install._protected, case, selected, row, b"".join(lines), kernel), "physical instruction")


def cases() -> list[Case]:
    return [Case("copy-install-independent-service-object-and-activation", _campaign),
            Case("copy-install-protected-imports-and-physical-instructions", _protected_install),
            Case("copy-install-root-clear-and-authority-controls", _transfers),
            Case("copy-install-stack-closure-and-transfer-controls", _stack),
            Case("copy-install-reviewed-model-inputs", _model_inputs),
            Case("copy-install-reviewed-python-inputs", _python_inputs),
            Case("copy-install-source-and-generated-output-drift", _sources),
            Case("copy-install-drift-preserves-existing-report", _publication)]
