# SPDX-License-Identifier: Apache-2.0
"""Mutation controls for the [protected history reader](../vos/holdfast_packet_history.py#verify)."""

import gzip
import json
from collections import Counter
from collections.abc import Callable
from copy import copy, deepcopy
from dataclasses import replace
from typing import Any
from unittest.mock import patch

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
from vos import holdfast_packet_loans as loans
from vos.corpus import find_root
from vos.holdfast_packet_stack import PhysicalStack
from vos.holdfast_packet_switch import Switch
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
    linked.handoff = True
    sources = holdfast_handoff_census.HANDOFF_SOURCES
    proof = linked.proof(sources, core["rocq"]["unit_sha256"], history._review_source(declarations, linked=True))
    ensure(digest_bytes(history._canonical(proof)) == "1e6f793935d6937a98b671042b893a98047cc95382f33ebcc08a0fab86640e45",
           "resumed caller and callback order proofs differ from the reviewed history")
    changes = [
        lambda p: p["unit_sha256"].pop("packet_callback_context.v"),
        lambda p: p["unit_sha256"].update({"packet_abi.v": p["unit_sha256"]["packet_handoff.v"]}),
        lambda p: p["unit_sha256"].update({"ExecutedPacket.v": execution._ROUNDTRIP_GENERATED["ExecutedPacket.v"]}),
        lambda p: p["theorems"].remove("PacketCallbackPrivacy.save_private"),
        lambda p: p["theorems"].remove("PacketCallbackOrder.serialize"),
        lambda p: p["theorems"].remove("PacketSession.retired_across_returns"),
        lambda p: p["theorems"].remove("PacketRestart.after_drain"),
        lambda p: p["theorems"].remove("PacketHandoff.through_close"),
        lambda p: p["theorems"].remove("ExecutedPacket.order_truncated"),
        lambda p: p["theorems"].remove("ExecutedPacket.footprint_empty"),
        lambda p: p["theorems"].remove("ExecutedPacket.handoff_full"),
        lambda p: p["theorems"].append("ExecutedPacket.handoff_truncated"),
    ]
    for change in changes:
        altered = deepcopy(proof)
        change(altered)
        try:
            history._proof({"rocq": altered}, sources, core, declarations, None, linked)
        except ValueError as error:
            ensure("projection inventory" in str(error), f"unexpected handoff proof failure: {error}")
        else:
            raise AssertionError("accepted altered packet handoff or callback order proof")
    linked.schedule = True
    sources = holdfast_handoff_census.SCHEDULE_SOURCES
    proof = linked.proof(sources, core["rocq"]["unit_sha256"], history._review_source(declarations, linked=True))
    ensure(digest_bytes(history._canonical(proof["theorems"])) ==
           "7a4c050d7b18886f11cbb9344d8ac05ffaaa3a7b4918ded4dfb70947dea5c898",
           "scheduled proof inventory differs from the reviewed history")
    changes = [
        lambda p: p["unit_sha256"].pop("packet_schedule.v"),
        lambda p: p["unit_sha256"].update(execution._HANDOFF_GENERATED),
        lambda p: p["theorems"].remove("PacketFootprint.frame_reads"),
        lambda p: p["theorems"].remove("PacketResidue.abort_control"),
        lambda p: p["theorems"].remove("PacketSchedule.recover"),
        lambda p: p["theorems"].remove("PacketSchedule.compose"),
        lambda p: p["theorems"].remove("ExecutedPacket.schedule_truncated"),
        lambda p: p["theorems"].remove("ExecutedPacket.schedule_full"),
        lambda p: p["axioms"].append("assumed_callback"),
    ]
    for change in changes:
        altered = deepcopy(proof)
        change(altered)
        try:
            history._proof({"rocq": altered}, sources, core, declarations, None, linked)
        except ValueError as error:
            ensure("projection inventory" in str(error), f"unexpected schedule proof failure: {error}")
        else:
            raise AssertionError("accepted altered packet schedule proof")
    linked.verdict = True
    sources = holdfast_handoff_census.VERDICT_SOURCES
    proof = linked.proof(sources, core["rocq"]["unit_sha256"], history._review_source(declarations, linked=True))
    ensure(digest_bytes(history._canonical(proof["theorems"])) ==
           "ae5908d05d4f676cc04b7e2c6aeb85230c37a3cc140d1fef4d35576d6d336cf7",
           "verdict proof inventory differs from the reviewed history")
    changes = [
        lambda p: p["unit_sha256"].pop("packet_physical_stack.v"),
        lambda p: p["unit_sha256"].update(execution._SCHEDULE_GENERATED),
        lambda p: p["unit_sha256"].update({"packet_scrub.v": holdfast_handoff_census.SCHEDULE_SOURCES[
            "tools/rocq/packet_scrub.v"]}),
        lambda p: p["theorems"].remove("PacketProgress.switched"),
        lambda p: p["theorems"].remove("PacketTransport.divergent"),
        lambda p: p["theorems"].remove("PacketTransport.aborted"),
        lambda p: p["theorems"].remove("PacketControl.prefixes"),
        lambda p: p["theorems"].remove("PacketResumedControl.recover"),
        lambda p: p["theorems"].remove("PacketPhysicalStack.reload"),
        lambda p: p["theorems"].remove("PacketVerdict.publication"),
        lambda p: p["theorems"].remove("ExecutedPacket.progress_truncated"),
        lambda p: p["theorems"].remove("ExecutedPacket.resumed_control_empty"),
        lambda p: p["theorems"].remove("ExecutedPacket.physical_full"),
        lambda p: p["theorems"].remove("ExecutedPacket.verdict_truncated"),
        lambda p: p["axioms"].append("assumed_stack_recovery"),
    ]
    for change in changes:
        altered = deepcopy(proof)
        change(altered)
        try:
            history._proof({"rocq": altered}, sources, core, declarations, None, linked)
        except ValueError as error:
            ensure("projection inventory" in str(error), f"unexpected verdict proof failure: {error}")
        else:
            raise AssertionError("accepted altered packet verdict proof")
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


def _storage() -> None:
    """Check all linked word counts against the reviewed report, including unvisited words."""
    report, _, protected, receipt, logs, core = _fixture()
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes(), object_pairs_hook=unique_object)
    calls = receipt["target_entry_observations"]["first_slice"]["calls"]
    scenarios = {item["case"]: item for item in calls}
    accesses = holdfast_native_execution.expected_packet_memory(calls)

    def reader() -> execution.Linked:
        return execution.Linked(None, calls, sentry=True, roundtrip=True, handoff=True, schedule=True,
                                verdict=True, storage=True)

    linked = reader()
    visits = {}
    declarations = []
    for name in history.ALL_CASES:
        row = report["cases"][name]
        records = history._records(report, name, row, logs[name], None)
        call = caller.invocation(records, name, row["symbols"], row["result_address"], layout)
        _, row["guard_data_authority"] = history._replay(records, call)
        row["observed_peak_frame_bytes"] = {
            "truncated": 320, "empty": 560, "full": 560, "partial": 560, "checksum": 496,
        }.get(name, 432)
        counts = [0] * row["scalar_words"]
        for record in records:
            if record.startswith("I "):
                counts[(int(record.split()[1], 16) - asm.TEXT_BASE) // 4] += 1
        visits[name] = row["retirements_by_word"] = counts
        scenario = scenarios["short" if name == "truncated" else name]
        review, _, _ = history._case(name, report, scenario, protected, logs, layout, b"", None,
                                     accesses.get(name, []), linked)
        declarations.append(review)
        if name not in {"truncated", "full"}:
            continue
        shifted = counts.copy()
        shifted[0] -= 1
        shifted[counts.index(0)] += 1
        row["retirements_by_word"] = shifted
        try:
            history._case(name, report, scenario, protected, logs, layout, b"", None, accesses.get(name, []), reader())
        except ValueError as error:
            ensure("instructions, entry or result" in str(error), f"unexpected retirement failure: {error}")
        else:
            raise AssertionError(f"accepted shifted {name} retirement with unchanged total")
        row["retirements_by_word"] = counts
        base = (execution._transcript(name, records) + execution._schedule_subject(name)
                + "".join(execution._verdict_subjects(name)).encode("ascii"))
        subjects = "".join(execution._storage_subjects(name, counts)).encode("ascii")
        linked.units["ExecutedPacket.v"] = base + subjects
        linked.check_transcript(name, records, counts)
        for missing in (None, []):
            try:
                linked.check_transcript(name, records, missing)
            except ValueError as error:
                ensure("observation projection" in str(error), str(error))
            else:
                raise AssertionError(f"accepted {name} without per-word counts")
        for field in ("image", "checked_sentry", "independent", "transcript", "visits"):
            linked.units["ExecutedPacket.v"] = base + subjects.replace(f"{field}_{name}".encode(), b"other")
            try:
                linked.check_transcript(name, records, counts)
            except ValueError as error:
                ensure("observation projection" in str(error), f"unexpected storage failure: {error}")
            else:
                raise AssertionError(f"accepted changed {name} storage subject {field}")
    ensure(digest_bytes(history._canonical(visits)) == "7545fed34ed22d705870dd88579f8c449fbe4cf89bda5ba69dcc6c093df766c1",
           "per-word counts differ from the reviewed storage replay")
    sources = holdfast_handoff_census.STORAGE_SOURCES
    proof = linked.proof(sources, core["rocq"]["unit_sha256"], history._review_source(declarations, linked=True))
    ensure(digest_bytes(history._canonical(proof["theorems"])) ==
           "1483cb02f6191eba4ae38b378a0d295bee58b5363738422d3ac6925d9cfeb9ab",
           "storage proof inventory differs from the reviewed history")
    for law in ("PacketObservation.frequency", "PacketCapabilityBits.reload", "PacketStorage.other_granule",
                "PacketStorageReplay.prefix", "PacketGuardExecution.first_fault", "ExecutedPacket.storage_truncated",
                "ExecutedPacket.observations_full", "ExecutedPacket.disclosure_empty"):
        altered = deepcopy(proof)
        altered["theorems"].remove(law)
        try:
            history._proof({"rocq": altered}, sources, core, declarations, None, linked)
        except ValueError as error:
            ensure("projection inventory" in str(error), f"unexpected storage inventory failure: {error}")
        else:
            raise AssertionError(f"accepted missing storage law {law}")
    _packed_owner(linked, declarations, core, proof)


def _packed_owner(linked: execution.Linked, declarations: list[str], core: Data, prior: Data) -> None:
    """Keep the same ten histories and require the packed handoff for every validator exit."""
    ensure(not holdfast_handoff_census.requires_packet_owner(holdfast_handoff_census.STORAGE_REVISION),
           "initial storage replay was made to require later ownership proofs")
    linked.owner = holdfast_handoff_census.requires_packet_owner("f" * 40)
    ensure(linked.owner, "new packet replay omitted the packed ownership proofs")
    # Distinct fixture digests let the test redirect each unit without depending on a live checkout.
    paths = [f"tools/rocq/packet_storage_{unit}.v" for unit in ("call", "reader", "owner")]
    sources = {**holdfast_handoff_census.STORAGE_SOURCES, **{path: digest_bytes(path.encode()) for path in paths}}
    proof = linked.proof(sources, core["rocq"]["unit_sha256"], history._review_source(declarations, linked=True))
    ensure(digest_bytes(history._canonical(proof["theorems"])) ==
           "4f60bf6477a8ce15788c054043aa5cc668a973b1fda02416776f48821438c75e",
           "packed ownership proof inventory differs from the reviewed producer")
    source = execution._owner_source()
    ensure(proof["unit_sha256"]["StoredPacket.v"] == digest_bytes(source) ==
           "e1cff6df26b3ea0dd33d617ffeb3819b2d2f1568f62a0574bec52c442a56e7a5",
           "stored entry and return subjects differ from the reviewed producer")

    def reject(changed: Data, label: str) -> None:
        try:
            history._proof({"rocq": changed}, sources, core, declarations, None, linked)
        except ValueError as error:
            ensure("projection inventory" in str(error), f"unexpected packed proof failure: {error}")
        else:
            raise AssertionError(f"accepted changed packed packet proof {label}")

    reject(prior, "missing ownership evidence")
    for law in sorted(set(proof["theorems"]).difference(prior["theorems"])):
        changed = proof["theorems"].copy()
        changed.remove(law)
        reject(proof | {"theorems": changed}, law)
    reject(proof | {"theorems": [*proof["theorems"], "StoredPacket.returned_truncated"]}, "guard return")
    units = proof["unit_sha256"]
    for path in paths:
        name = path.rsplit("/", 1)[1]
        ensure(units[name] == sources[path], f"packed proof unit differs: {name}")
        reject(proof | {"unit_sha256": units | {name: units["packet_storage.v"]}}, name)
    for field in ("boundary_truncated", "truncated_stores", "image_empty", "call_full", "switch_short",
                  "stores_overlap", "transcript_bad_magic", "trace_checksum", "checked_sentry_oversized",
                  "startup_partial", "execution_full", "access_empty", "footprint_bad_flags_and_oversized"):
        altered = source.replace(field.encode(), b"other", 1)
        ensure(altered != source, f"missing packed proof binding {field}")
        reject(proof | {"unit_sha256": units | {"StoredPacket.v": digest_bytes(altered)}}, field)


def _schedule() -> None:
    """Bind both schedule routes to the exact transcripts in the reviewed proof unit."""
    report, _, _, _, logs, _ = _fixture()
    linked = execution.Linked(None, [], sentry=True, roundtrip=True, handoff=True, schedule=True)
    records = {
        name.replace("-", "_"): history._records(report, name, report["cases"][name], logs[name], None)
        for name in history.ALL_CASES
    }
    transcripts = b"".join(execution._transcript(key, rows) for key, rows in records.items())
    subjects = b"".join(execution._schedule_subject(key) for key in records)
    ensure(digest_bytes(transcripts) == "b7bef760896c3ce35148e6eea94c9629ca7595017ef1b35b98632def4a146100",
           "packet retirements differ from the reviewed schedule inputs")
    ensure(digest_bytes(subjects) == "debaa10eef4f375b8228307eb7b626fdb2ee5aadddb55b17dd7e60555b4d1028",
           "packet schedules differ from the reviewed theorem subjects")
    linked.units["ExecutedPacket.v"] = transcripts + subjects
    for key, rows in records.items():
        linked.check_transcript(key, rows)

    def reject(key: str, source: bytes, rows: list[str], reason: str) -> None:
        linked.units["ExecutedPacket.v"] = source
        try:
            linked.check_transcript(key, rows)
        except ValueError as error:
            ensure(reason in str(error), f"unexpected schedule failure: {error}")
        else:
            raise AssertionError(f"accepted altered {key} {reason}")

    for key, other in (("full", "partial"), ("truncated", "short")):
        source = execution._transcript(key, records[key])
        subject = execution._schedule_subject(key)
        reject(key, source + subject, records[other], "transcript")
        reject(key, source + subject + subject, records[key], "schedule")
        for field in (("image", "transcript", "boundary") if key == "truncated" else
                      ("image", "transcript", "call", "stores", "trace", "checked_sentry", "startup",
                       "switch", "execution", "funded", "access", "footprint")):
            changed = subject.replace(f"{field}_{key}".encode(), f"{field}_{other}".encode())
            reject(key, source + changed, records[key], "schedule")

    linked.verdict = True
    verdicts = sorted(s.encode("ascii") for key in records for s in execution._verdict_subjects(key))
    ensure(digest_bytes(b"".join(verdicts)) == "379ce9012e4723b8543635a0599cb122df9c477cb619c2b8e2f757df47e72738",
           "progress and verdict subjects differ from the reviewed proof unit")
    for key, rows in records.items():
        projection = b"".join(s.encode("ascii") for s in execution._verdict_subjects(key))
        source = execution._transcript(key, rows) + execution._schedule_subject(key)
        linked.units["ExecutedPacket.v"] = source + projection
        linked.check_transcript(key, rows)
        reject(key, source + projection * 2, rows, "verdict")
        other = "short" if key == "truncated" else "truncated"
        for field in ("image", "frames", "transcript", "verified", "checked_sentry", "schedule", "physical"):
            changed = projection.replace(f"{field}_{key}".encode(), f"{field}_{other}".encode())
            reject(key, source + changed, rows, "verdict")
        entered = b"false" if key == "truncated" else b"true"
        for old, new in ((b"560", b"576"), (b"2000", b"2001"), (b"Nat.pred", b"Nat.succ"),
                         (entered + b".", b"true." if key == "truncated" else b"false.")):
            reject(key, source + projection.replace(old, new), rows, "verdict")


def _sentry() -> None:
    """Use the shared harness words and change the guard even on edges absent from the Sail logs."""
    report, _, _, receipt, logs, _ = _fixture()
    scenarios = {item["case"]: item for item in receipt["target_entry_observations"]["first_slice"]["calls"]}
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes(), object_pairs_hook=unique_object)
    routines = loans.Routines.from_layout(layout)
    entries = {}
    for name in history.ALL_CASES:
        row = report["cases"][name]
        records = history._records(report, name, row, logs[name], None)
        call = caller.invocation(records, name, row["symbols"], row["result_address"], layout)
        entry = history._Entry(call, row["symbols"][composition_packet.RAW_ENTRY_SYMBOL])
        truncated = name == "truncated"
        entry.roundtrip = history._Roundtrip(call, entry.raw, scenarios["short" if truncated else name], truncated,
                                            routines)
        history._replay(records, call, entry=entry, stack=PhysicalStack(call, truncated=truncated))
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


def _physical_stack() -> None:
    """Corrupt live interpreter state while returning unmodified effects to the trace reader."""
    report, _, _, _, logs, _ = _fixture()
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes(), object_pairs_hook=unique_object)
    row = report["cases"]["full"]
    records = history._records(report, "full", row, logs["full"], None)
    call = caller.invocation(records, "full", row["symbols"], row["result_address"], layout)
    original = history._Execution.step
    base = call.bases["arena"]

    def reject(trigger: str, operands: list[int], change: Callable[[history._Execution], object], reason: str) -> None:
        def altered(machine: history._Execution, op: str, args: list[int]) -> list[str]:
            effects = original(machine, op, args)
            if op == trigger and args == operands:
                change(machine)
            return effects

        with patch.object(history._Execution, "step", altered):
            try:
                history._replay(records, call, stack=PhysicalStack(call, truncated=False))
            except ValueError as error:
                ensure(reason in str(error), f"unexpected stack or verdict failure: {error}")
            else:
                raise AssertionError(f"accepted a changed {reason}")

    reject("cmove", [30, 2], lambda s: s.registers.pop(30), "copied parent")
    reject("cincoffsetimm", [2, 2, -16], lambda s: s.registers.pop(2), "live stack cursor")
    reject("sc", [30, 0, 2], lambda s: s.tags.remove(base - 16), "live stack slot")
    reject("sc", [1, 8, 2], lambda s: s.data.pop(base + 304), "live stack slot")
    reject("lc", [1, 8, 2], lambda s: s.registers.pop(1), "live return sentry")
    reject("csetaddr", [31, 4, 6], lambda s: s.registers.pop(31), "wrong operands")
    reject("sd", [5, 0, 31], lambda s: s.tags.add(asm.DATA_BASE), "verdict publication")
    reject("sd", [5, 0, 31], lambda s: s.data.pop(asm.DATA_BASE + 7), "verdict publication")


def _switch_cuts() -> None:
    """Keep the recorded effects fixed while perturbing individual switch operations."""
    report, _, _, _, logs, _ = _fixture()
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes())
    for name in ("full", "truncated"):
        row = report["cases"][name]
        records = history._records(report, name, row, logs[name], None)
        call = caller.invocation(records, name, row["symbols"], row["result_address"], layout)
        switches: Counter[str] = Counter()
        stack = PhysicalStack(call, truncated=name == "truncated")
        counts, _ = history._replay(records, call, stack=stack, switches=switches)
        steps = sum(counts.values())
        ensure(steps > 0 and switches == {"cuts": steps, "instructions": 123 * steps}, "switch coverage")

    base = 0x10000
    switch = Switch(history.Decoder(), base)
    original = history._Execution.step

    def reject(trigger: str, operands: list[int], change: Callable[[history._Execution], object], reason: str) -> None:
        def altered(machine: history._Execution, op: str, args: list[int]) -> list[str]:
            effects = original(machine, op, args)
            if op == trigger and args == operands:
                change(machine)
            return effects

        with patch.object(history._Execution, "step", altered):
            try:
                switch.interrupt(history._Execution())
            except ValueError as error:
                ensure(reason in str(error), f"unexpected switch failure: {error}")
            else:
                raise AssertionError(f"switch accepted changed {reason}")

    reject("sc", [1, 8, 31], lambda m: m.tags.remove(base + 8), "saved bytes or tag")
    reject("lui", [31, 0], lambda m: m.registers.update({31: (1, switch.window)}), "register exposed")
    reject("lc", [1, 8, 31], lambda m: m.registers.update({1: (0, m.registers[1][1])}), "restored register")
    reject("sd", [0, 248, 31], lambda m: m.tags.add(base + 248), "scrub")
    reject("sd", [0, 0, 31], lambda m: m.data.update({base + 512: 1}), "suspended memory")
    reject("sd", [0, 8, 31], lambda m: setattr(m, "pc", m.pc + 4), "instruction count")
    meta = switch.window // caller._ADDRESS_LIMIT
    reject("sc", [1, 8, 31], lambda m: m.bounds.update({meta: (base, base + 248)}), "outside authority")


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
    for role, reg, size, _ in composition_packet._GUARD_SPECS:
        lo = call.bases[role]
        machine.bounds[call.registers[reg][1] // caller._ADDRESS_LIMIT] = lo, lo + size
    _loan_controls(machine, call, expected, loans.Routines.from_layout(layout))


def _loan_controls(machine: history._Execution, call: caller.Invocation, expected: Data,
                   routines: loans.Routines) -> None:
    """Keep the published success intact while changing the trusted caller or resumed bytes."""
    before = deepcopy(vars(machine))
    loans.exercise(routines, machine, call, expected)
    ensure(vars(machine) == before, "loan probes changed the resumed caller")

    def reject(reason: str, code: loans.Routines = routines) -> None:
        try:
            loans.exercise(code, machine, call, expected)
        except ValueError as error:
            ensure(reason in str(error), f"unexpected loan failure: {error}")
        else:
            raise AssertionError(f"accepted changed packet loan {reason}")

    # A read of the cursor in place of its identical logical base leaves the grant unchanged.
    for role, index, changed, failure in (
        ("reader", 1, ("addi", [15, 0, 0]), "status latch"),
        ("reader", 8, ("ld", [6, 16, 11]), "metadata reads"),
        ("reader", 24, ("cmove", [14, 14]), "read-only permission"),
        ("owner", 0, ("bne", [15, 0, 4]), "metadata reads"),
        ("owner", 5, ("cmove", [14, 14]), "restored packet destination"),
    ):
        altered = deepcopy(routines)
        (altered.reader if role == "reader" else altered.owner)[index] = changed
        reject(failure, altered)
    result = call.bases["result"]
    for offset in (4, 8, 16, 24, 32, 40, 44, 48):
        machine.data[result + offset] ^= 1
        reject("step bound")
        machine.data[result + offset] ^= 1
    # Return the expected instruction effects, but leave stale authority in a register or tag.
    original = history._Execution.step

    def stale_register(state: history._Execution, op: str, args: list[int]) -> list[str]:
        if op == "addi" and args == [31, 0, 0]:
            state.pc += 4
            return [caller._write(31, 0)]
        return original(state, op, args)

    def stale_tag(state: history._Execution, op: str, args: list[int]) -> list[str]:
        effects = original(state, op, args)
        if op == "sb":
            state.tags.add(int(effects[0].split()[1], 16) & ~7)
        return effects

    with patch.object(history._Execution, "step", stale_register):
        reject("retained authority")
    with patch.object(history._Execution, "step", stale_tag):
        reject("bytes or tags")
    machine.data[call.bases["arena"] + 68] ^= 1
    reject("wrong payload")


def _loan_words() -> None:
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes(), object_pairs_hook=unique_object)
    routines = loans.Routines.from_layout(layout)
    linked = execution.Linked(None, [], sentry=True, roundtrip=True, handoff=True)
    instructions = {role: routines.words(role) for role in ("reader", "owner")}
    ensure(digest_bytes(history._canonical(instructions)) == "5a0a8577a09431e1f9f7229b2351510833bf8cc1dc3ac463d665140d471a2a87",
           "trusted reader and owner differ from the reviewed proof vectors")
    source = "".join(f"Definition {role} : list N := {execution._rows([f'0x{word:08x}' for word in words], 8)}.\n"
                     for role, words in instructions.items()).encode("ascii")
    linked.units["ExecutedPacket.v"] = source
    linked.check_routines(routines)
    for role, words in instructions.items():
        # Mutate even the reader's final self-loop. Valid returns never visit it.
        word = f"0x{words[-1]:08x}".encode("ascii")
        linked.units["ExecutedPacket.v"] = source.replace(word, b"0x00000000")
        try:
            linked.check_routines(routines)
        except ValueError as error:
            ensure(f"{role} instructions" in str(error), f"unexpected loan projection failure: {error}")
        else:
            raise AssertionError(f"accepted changed {role} words")


def cases() -> list[Case]:
    return [
        Case("protected history inventory, toolchain, claims and cross-report bindings", _identity),
        Case("protected history entry, scalar execution counts and validator results", _entry),
        Case("protected history theorem types, units and assumption inventory", _proof),
        Case("protected history rehashed spills, payload access, publication and caller readback", _effects),
        Case("protected history rehashed root, arithmetic, capability and control effects", _execution),
        Case("linked packet guard authority, stack, execution and successive reader proofs", _linked),
        Case("linked packet counts, guard disclosure, packed entry and ownership on every exit", _storage),
        Case("packet schedules bind the guard, caller stores and uninterrupted Sail retirements", _schedule),
        Case("packet frame reservations, suspended return authority and final host verdict", _physical_stack),
        Case("packet switch saves, register clearing, clobber, reload and window scrub", _switch_cuts),
        Case("packet sentry and guard refusal edges from the observed caller grants", _sentry),
        Case("packet setup writes, first validator state and complete result at return", _roundtrip),
        Case("packet reader and owner proof words from the checked call layout", _loan_words),
    ]
