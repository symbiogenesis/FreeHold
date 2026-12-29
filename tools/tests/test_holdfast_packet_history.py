# SPDX-License-Identifier: Apache-2.0
"""Mutation controls for the [protected history reader](../vos/holdfast_packet_history.py#verify)."""

import gzip
import json
from collections.abc import Callable
from copy import copy, deepcopy
from dataclasses import replace
from typing import Any

from tests.harness import Case, ensure
from vos import (
    asm,
    composition_packet,
    dialect,
    holdfast_handoff_census,
    holdfast_native_execution,
    holdfast_pin,
    trace,
)
from vos import holdfast_packet_caller as caller
from vos import holdfast_packet_execution as execution
from vos import holdfast_packet_history as history
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]
type Inputs = tuple[Data, Data, Data, Data, dict[str, bytes], Data]


def _fixture() -> Inputs:
    root = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-36bfa91-20261227"

    def record(name: str) -> Data:
        raw = read_record(root / name)
        return json.loads(gzip.decompress(raw) if name.endswith(".gz") else raw, object_pairs_hook=unique_object)

    logs = {name: gzip.decompress(read_record(root / f"history-{name}.sail.log.gz")) for name in history.ALL_CASES}
    return (record("protected-history.json"), record("verifiedos-handoff.json.gz"),
            record("protected-entry-report.json"), record("qualification.json.gz"), logs,
            record("packet-source-core.json"))


def _verify(inputs: Inputs) -> Data:
    report, handoff, protected, qualification, logs, core = inputs
    return history.verify(report, handoff, protected, qualification, logs, core=core)


def _reject(inputs: Inputs, reason: str) -> None:
    try:
        _verify(inputs)
    except ValueError as error:
        ensure(reason in str(error), f"expected {reason}, got {error}")
    else:
        raise AssertionError(f"accepted changed protected packet history {reason}")


def _identity() -> None:
    inputs = _fixture()
    report = inputs[0]
    result = _verify(inputs)
    ensure(result["cases"] == len(history.ALL_CASES) and result["theorems"] == len(report["rocq"]["theorems"])
           and result["retired"] == sum(sum(c["replayed_instructions"].values()) for c in report["cases"].values())
           and result["peak_stack_bytes"] == 240 and result["axioms"] == []
           and result["deployed_claims_closed"] is False, "protected packet summary differs")
    changes: list[tuple[Callable[[Data], object], str]] = [
        (lambda r: r.update(production_admission=True), "report fields"),
        (lambda r: r.update(deployed_claims_closed=True), "deployed claims"),
        (lambda r: r["execution_scope"]["cases"]["truncated"]["linked_path"].pop(), "execution scope"),
        (lambda r: r["cases"].pop("overlap"), "case inventory"),
        (lambda r: r["producers"]["ccomp"].update(path="/unrelated/ccomp"), "protected compiler binding"),
        (lambda r: r["compiler_processes"][0].update(returncode=False), "preprocess compiler process"),
        (lambda r: r["cases"]["full"]["process"].update(returncode=1), "simulator process"),
        (lambda r: r["cases"]["full"].update(assembly_sha256="0" * 64), "assembly, ELF or simulator bytes"),
    ]
    for change, reason in changes:
        altered = deepcopy(inputs)
        change(altered[0])
        _reject(altered, reason)
    altered = deepcopy(inputs)
    altered[4].pop("truncated")
    _reject(altered, "trace inventory")
    altered = deepcopy(inputs)
    altered[2]["cases"]["short"]["result_address"] += 8
    _reject(altered, "three-case protected report")
    altered = deepcopy(inputs)
    altered[3]["source_sha256"] = "0" * 64
    _reject(altered, "first-slice input")
    path = "tools/toolchain/packet_machine.py"
    inputs[1]["source_closure"][path] = "0" * 64
    _reject(inputs, path)


def _entry() -> None:
    inputs = _fixture()
    changes: list[Callable[[Data], object]] = [
        lambda row: row["entry_binding"].update(raw_bind="STB_GLOBAL"),
        lambda row: row.update(guard_memory_events=False),
        lambda row: row["localized_exports"].pop(),
        lambda row: row.pop("validator"),
        lambda row: row["validator"]["view"].update(perm_write=1),
        lambda row: row["validator"].update(after=row["validator"]["before"]),
    ]
    for change in changes:
        altered = deepcopy(inputs)
        change(altered[0]["cases"]["full"])
        _reject(altered, "full instructions, entry or result")
    counts = inputs[0]["cases"]["full"]["replayed_instructions"]
    counts["lbu"] -= 1
    counts["sb"] += 1
    _reject(inputs, "full instructions, entry or result")


def _proof() -> None:
    inputs = _fixture()
    changes: list[Callable[[Data], object]] = [
        lambda proof: proof.update(rocq_verified=1),
        lambda proof: proof["axioms"].append("assumed_success"),
        lambda proof: proof["theorems"].remove("ReviewedPacket.reviewed_truncated"),
        lambda proof: proof["unit_sha256"].pop("packet_history_review.v"),
        lambda proof: proof["unit_sha256"].update({"ReviewedPacket.v": proof["unit_sha256"]["ObservedPacket.v"]}),
    ]
    for change in changes:
        altered = deepcopy(inputs)
        change(altered[0]["rocq"])
        _reject(altered, "theorem, assumption or projection inventory")
    inputs[5]["rocq"]["unit_sha256"].clear()
    _reject(inputs, "theorem, assumption or projection inventory")


def _rebind(inputs: Inputs, before: str, after: str, reason: str) -> None:
    """Refresh the process and normalized trace so semantic controls must reject the new effect."""
    altered = deepcopy(inputs)
    logs = altered[4]
    row = altered[0]["cases"]["full"]
    process = row["process"]
    split = process["stdout_bytes"]
    raw = logs["full"]
    ensure(len(before) == len(after) and raw.count(before.encode()) == 1, f"ambiguous history effect {before}")
    logs["full"] = changed = raw.replace(before.encode(), after.encode())
    row["log_sha256"] = process["log_sha256"] = digest_bytes(changed)
    process["stdout_sha256"] = digest_bytes(changed[:split])
    row["normalized_trace_digest"] = trace.digest(trace.normalize_commit(changed[:split].decode().splitlines()))
    _reject(altered, reason)


def _effects() -> None:
    inputs = _fixture()
    row = inputs[0]["cases"]["full"]
    result = row["result_address"]
    write = f"W {result + 48:016X} 4 0 0000000"
    for old, new in (("1", "0"), ("0", "1")):
        _rebind(inputs, write + old, write + new, "result store")
    read = f"R {result:016X} 4 0 0000000"
    _rebind(inputs, read + "1", read + "0", "caller readback")
    save = f"{result - 136 - 8:016X} 8 1 "
    sentry = caller._DEVELOPMENT_PCC | caller._BACKWARD | row["resume_pc"]
    _rebind(inputs, f"W {save}{sentry:016X}", f"W {save}{sentry ^ 8:016X}", "tagged stack address or source")
    reloads = [f"R {save}{value:016X}\nX 1 1 {value:016X}" for value in (sentry, sentry ^ 8)]
    _rebind(inputs, reloads[0], reloads[1], "reload differs from a live spill")
    lines = inputs[4]["full"].decode().splitlines()
    index = max(i for i, line in enumerate(lines) if line == f"R {result - 4:016X} 1 0 10")
    # Preserve the cursor, address, byte and register tag. Change the authority on the second payload read.
    before = "\n".join(lines[index - 2:index + 1])
    prefix, bits = lines[index - 2].rsplit(" ", 1)
    lines[index - 2] = f"{prefix} {int(bits, 16) ^ (1 << 59):016X}"
    _rebind(inputs, before, "\n".join(lines[index - 2:index + 1]), "lacks its argument authority")


def _execution() -> None:
    inputs = _fixture()
    _rebind(inputs, "X 4 1 C800000000000000", "X 4 0 C800000000000000", "effects differ for cmove")
    _rebind(inputs, "X 5 0 0000000080008000", "X 5 0 0000000080008001", "effects differ for slli")
    _rebind(inputs, "X 31 1 C800000080008000", "X 31 1 4800000080008000", "effects differ for csetaddr")
    # Reverse the caller's last conditional branch, leaving the original successful path intact.
    pc = asm.TEXT_BASE + 80
    branches = [f"{pc:016X} {dialect.encode(op, [10, 0, pc + 28], pc):08X}" for op in ("beq", "bne")]
    _rebind(inputs, branches[0], branches[1], "replay PC or effects")


def _linked() -> None:
    """The executable and normalized traces are identical on both sides of the linked proof transition."""
    report, _, protected, receipt, logs, core = _fixture()
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes(), object_pairs_hook=unique_object)
    calls = receipt["target_entry_observations"]["first_slice"]["calls"]
    scenarios = {item["case"]: item for item in calls}
    accesses = holdfast_native_execution.expected_packet_memory(calls)
    linked = execution.Linked(None, calls)
    declarations = []
    authority = {}
    for name in history.ALL_CASES:
        row = report["cases"][name]
        records = history._records(report, name, row, logs[name], None)
        call = caller.invocation(records, name, row["symbols"], row["result_address"], layout)
        _, census = history._replay(records, call)
        authority[name] = census
        row["guard_data_authority"] = census
        row["observed_peak_frame_bytes"] = {
            "truncated": 320, "empty": 560, "full": 560, "partial": 560, "checksum": 496,
        }.get(name, 432)
        scenario = scenarios["short" if name == "truncated" else name]
        review, _, _ = history._case(name, report, scenario, protected, logs, layout, b"", None,
                                     accesses.get(name, []), linked)
        declarations.append(review)
    # Independent digests of the authority and kernel inventories in the linked producer report.
    ensure(digest_bytes(history._canonical(authority)) == "2b129c18a141a19f8872142d56ce16e615dd23cc04d8cb85aa5c90f7f9e9c4cd",
           "linked caller authority differs from the reviewed report")
    ensure(digest_bytes(execution._session(calls)) == "1e39f033a0d523542098937fbcaf61a9b8689c4d5a1aa95448171b71a17f282b",
           "successive call budget, stale handles or payload results differ")
    sources = holdfast_handoff_census.PACKET_EXECUTION_SOURCES
    proof = linked.proof(sources, core["rocq"]["unit_sha256"], history._review_source(declarations, linked=True))
    ensure(digest_bytes(history._canonical(proof)) == "4c7e7a6eef9a7774f05fe5d73372dde45f1427afd0545f5e00c317dd414321c7",
           "linked projection or proof facts differ from the reviewed report")
    changes: list[Callable[[Data], object]] = [
        lambda p: p["theorems"].remove("ExecutedPacket.successive_calls"),
        lambda p: p["theorems"].remove("CallerPacket.switch_truncated"),
        lambda p: p["theorems"].remove("ExecutedPacket.interrupted_full"),
        lambda p: p["unit_sha256"].update({"ExecutedPacket.v": p["unit_sha256"]["ObservedPacket.v"]}),
        lambda p: p["linked_control_flow"]["theorems"].remove("LinkedPacket.origins_full"),
        lambda p: p["linked_control_flow"]["unit_sha256"].update({"LinkedPacket.v": "0" * 64}),
        lambda p: p["linked_control_flow"]["axioms"].append("unproved_transfer"),
        lambda p: p["linked_control_flow"].update(frame_bound_bytes=240),
        lambda p: p["linked_control_flow"]["indirect_accesses"].update(truncated=False),
        lambda p: p["linked_control_flow"]["executable_words"].update(full=0),
    ]
    for change in changes:
        altered = deepcopy(proof)
        change(altered)
        try:
            history._proof({"rocq": altered}, sources, core, declarations, None, linked)
        except ValueError as error:
            ensure("projection inventory" in str(error), f"unexpected proof failure: {error}")
        else:
            raise AssertionError("accepted altered linked packet proof")
    linked.sentry = True
    sources = holdfast_handoff_census.SENTRY_SOURCES
    proof = linked.proof(sources, core["rocq"]["unit_sha256"], history._review_source(declarations, linked=True))
    ensure(digest_bytes(history._canonical(proof)) == "3c5c972757ed14482856457b2d0efe6785afdf5b20e4a9be28198bd52db8c9df",
           "sentry and switch proofs differ from the reviewed history")
    for name in ("PacketGuardExecution.reject", "PacketSentry.before_metadata", "PacketSentrySwitch.all_cuts",
                 "ExecutedPacket.callbacks_truncated", "ExecutedPacket.resumed_metadata_full"):
        altered = deepcopy(proof)
        altered["theorems"].remove(name)
        try:
            history._proof({"rocq": altered}, sources, core, declarations, None, linked)
        except ValueError as error:
            ensure("projection inventory" in str(error), f"unexpected sentry proof failure: {error}")
        else:
            raise AssertionError(f"accepted a missing sentry theorem {name}")
    linked.roundtrip = True
    sources = holdfast_handoff_census.ROUNDTRIP_SOURCES
    proof = linked.proof(sources, core["rocq"]["unit_sha256"], history._review_source(declarations, linked=True))
    ensure(digest_bytes(history._canonical(proof)) == "ff841293212ad5522004cba980aca9507b648a574ac1b6724020123da3456734",
           "startup and validator return proofs differ from the reviewed history")
    changes = [
        lambda p: p["unit_sha256"].pop("packet_startup.v"),
        lambda p: p["unit_sha256"].update({"packet_roundtrip.v": p["unit_sha256"]["packet_startup.v"]}),
        lambda p: p["theorems"].remove("PacketStartup.before_metadata"),
        lambda p: p["theorems"].remove("PacketRoundtrip.through_validator"),
        lambda p: p["theorems"].remove("ExecutedPacket.boundary_truncated"),
        lambda p: p["theorems"].remove("ExecutedPacket.startup_empty"),
        lambda p: p["theorems"].remove("ExecutedPacket.funded_short"),
        lambda p: p["theorems"].remove("ExecutedPacket.roundtrip_full"),
        lambda p: p["theorems"].append("ExecutedPacket.roundtrip_truncated"),
    ]
    for change in changes:
        altered = deepcopy(proof)
        change(altered)
        try:
            history._proof({"rocq": altered}, sources, core, declarations, None, linked)
        except ValueError as error:
            ensure("projection inventory" in str(error), f"unexpected startup proof failure: {error}")
        else:
            raise AssertionError("accepted altered packet startup or validator return proof")
    changes = [
        lambda c: c.update(observed_peak_frame_bytes=240),
        lambda c: c["guard_data_authority"]["registers"].pop("c4"),
        lambda c: c["guard_data_authority"]["registers"]["c13"].update(permissions=6),
        lambda c: c["guard_data_authority"]["spills"].update({"0x8000c0f0": authority["full"]["registers"]["c2"]}),
    ]
    for change in changes:
        altered = deepcopy(report)
        change(altered["cases"]["full"])
        try:
            history._case("full", altered, scenarios["full"], protected, logs, layout, b"", None,
                          accesses["full"], execution.Linked(None, calls))
        except ValueError as error:
            ensure("full instructions, entry or result" in str(error), f"unexpected caller failure: {error}")
        else:
            raise AssertionError("accepted altered linked packet authority or peak")


def _sentry() -> None:
    """Use the shared harness words and change the guard even on edges absent from the Sail logs."""
    report, _, _, receipt, logs, _ = _fixture()
    scenarios = {item["case"]: item for item in receipt["target_entry_observations"]["first_slice"]["calls"]}
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes(), object_pairs_hook=unique_object)
    entries = {}
    for name in history.ALL_CASES:
        row = report["cases"][name]
        records = history._records(report, name, row, logs[name], None)
        call = caller.invocation(records, name, row["symbols"], row["result_address"], layout)
        entry = history._Entry(call, row["symbols"][composition_packet.RAW_ENTRY_SYMBOL])
        truncated = name == "truncated"
        entry.roundtrip = history._Roundtrip(call, entry.raw, scenarios["short" if truncated else name], truncated)
        history._replay(records, call, entry=entry)
        ensure(entry.roundtrip.phase == "returned" and entry.roundtrip.local_transfers > 0,
               f"missing startup or return check for {name}")
        entries[name] = entry
    summary = history._guard_replay(entries)
    ensure(summary == {"calls": 10, "refusals": 315, "peak_steps": 72, "step_bound": 74},
           f"unexpected sentry coverage {summary}")

    def reject(offset: int, replacement: history._Instruction, reason: str) -> None:
        # Mutate every copy so the refusal must come from execution.
        altered = {key: replace(item, guard=item.guard.copy()) for key, item in entries.items()}
        for entry in altered.values():
            if offset in entry.guard:
                entry.guard[offset] = replacement
        try:
            history._guard_replay(altered)
        except ValueError as error:
            ensure(reason in str(error), f"expected {reason}, got {error}")
        else:
            raise AssertionError(f"accepted altered guard instruction at {offset}")

    # The tag branch is never taken by the original callers. Skip it for an untagged argument.
    reject(4, ("beq", [5, 0, 4]), "lacks a tagged operand")
    reject(8, ("cgetbase", [5, 10]), "branch, exit or sentries")
    reject(12, ("bne", [5, 0, 4]), "hidden sentry field")
    stub = entries["truncated"].call.refusal - entries["truncated"].call.guard
    reject(stub, ("addiw", [10, 0, 0]), "refusal status")
    reject(stub, ("lbu", [10, 0, 11]), "non-register transfer")
    reject(stub + 4, ("cjal", [0, 0]), "step bound")
    entries["truncated"].guard.pop(stub)
    try:
        history._guard_replay(entries)
    except ValueError as error:
        ensure("incomplete packet guard instruction coverage" in str(error), f"unexpected refusal: {error}")
    else:
        raise AssertionError("accepted missing refusal words")


def _roundtrip() -> None:
    """Change the machine at a boundary while keeping the expected caller stores and report unchanged."""
    report, _, _, receipt, logs, _ = _fixture()
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes(), object_pairs_hook=unique_object)
    row = report["cases"]["full"]
    records = history._records(report, "full", row, logs["full"], None)
    call = caller.invocation(records, "full", row["symbols"], row["result_address"], layout)
    expected, = (c for c in receipt["target_entry_observations"]["first_slice"]["calls"] if c["case"] == "full")
    raw = row["symbols"][composition_packet.RAW_ENTRY_SYMBOL]
    trip = history._Roundtrip(call, raw, expected, False)
    machine = history._Execution()
    machine.registers = call.registers.copy()
    machine.data = call.memory.copy()
    base = call.bases["arena"]

    def reject(reason: str, *effects: str) -> None:
        try:
            copy(trip).observe(machine, list(effects))
        except ValueError as error:
            ensure(reason in str(error), f"expected {reason}, got {error}")
        else:
            raise AssertionError(f"accepted packet boundary mutation {reason}")

    reject("startup read", f"R {base + 64:016X} 1 0 00")
    reject("active stack", f"W {call.stack_base + 248:016X} 8 0 0000000000000000")
    machine.pc = call.guard
    trip.observe(machine, [])
    machine.pc = raw
    for at, reason in ((call.bases["packet_descriptor"] + 32, "packet_descriptor byte"),
                       (base + 128, "packet_descriptor backing")):
        byte = machine.data.pop(at)
        reject(reason)
        machine.data[at] = byte
    machine.tags.add(base + 64)
    reject("destination_descriptor backing")
    machine.tags.clear()
    trip.observe(machine, [])
    reject("validator entry")
    for step in call.body:
        if step.pc == call.resume:
            break
        for event in step.effects:
            if event.startswith("W "):
                _, address, _, _, data = event.split()
                machine.data.update(enumerate(bytes.fromhex(data)[::-1], int(address, 16)))
    machine.pc = call.resume
    for offset in range(52):
        at = call.bases["result"] + offset
        machine.data[at] ^= 1
        reject("published result")
        machine.data[at] ^= 1
    machine.data[base + 68] ^= 1
    reject("destination_descriptor backing")
    machine.data[base + 68] ^= 1
    trip.observe(machine, [])
    ensure(trip.phase == "returned", "did not check the published view")


def cases() -> list[Case]:
    return [
        Case("protected history inventory, toolchain, claims and cross-report bindings", _identity),
        Case("protected history entry, scalar execution counts and validator results", _entry),
        Case("protected history theorem types, units and assumption inventory", _proof),
        Case("protected history rehashed spills, payload access, publication and caller readback", _effects),
        Case("protected history rehashed root, arithmetic, capability and control effects", _execution),
        Case("linked packet guard authority, stack, execution and successive reader proofs", _linked),
        Case("packet sentry and guard refusal edges from the observed caller grants", _sentry),
        Case("packet setup writes, first validator state and complete result at return", _roundtrip),
    ]
