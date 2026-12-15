# SPDX-License-Identifier: Apache-2.0
"""Controls for the [Q39 validator decision](../vos/holdfast_clight_decision.py#verify_decision)."""

import gzip
import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_clight_decision, holdfast_pin, holdfast_readiness
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]
type Inputs = tuple[Data, Data, Data, bytes]


def _fixture() -> Inputs:
    directory = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-f6581d8-20261215"
    return (
        json.loads(read_record(directory / "packet-decision.json"), object_pairs_hook=unique_object),
        json.loads(read_record(directory / "packet-loop.json"), object_pairs_hook=unique_object),
        json.loads(gzip.decompress(read_record(directory / "verifiedos-handoff.json.gz")), object_pairs_hook=unique_object),
        gzip.decompress(read_record(directory / "first_slice.light.c.gz")),
    )


def _refuse(inputs: Inputs, label: str) -> None:
    try:
        holdfast_clight_decision.verify_decision(*inputs)
    except ValueError as error:
        ensure(label in str(error), f"expected {label}, got {error}")
    else:
        raise AssertionError(f"accepted altered decision {label}")


def _coverage() -> None:
    for short in ("1c6dced", "f6581d8"):
        directory = find_root() / holdfast_pin.EVIDENCE_REL / f"holdfast-q25ba-{short}-20261215"
        try:
            summary = holdfast_readiness.verify_packet_clight(
                read_record(directory / "packet-clight.json"),
                gzip.decompress(read_record(directory / "first_slice.light.c.gz")),
                json.loads(gzip.decompress(read_record(directory / "qualification.json.gz")), object_pairs_hook=unique_object),
                json.loads(gzip.decompress(read_record(directory / "verifiedos-handoff.json.gz")), object_pairs_hook=unique_object),
                read_record(directory / "packet-representation.json"), read_record(directory / "packet-read.json"),
                read_record(directory / "packet-caller.json"), read_record(directory / "packet-loop.json"),
            )
        except holdfast_readiness.ReadinessError as error:
            ensure(short == "f6581d8" and "decision report required" in str(error), str(error))
        else:
            ensure(short == "1c6dced" and "loop" in summary and "decision" not in summary,
                   "loop-only replay earned unexpected coverage")


def _bindings() -> None:
    inputs = _fixture()
    holdfast_clight_decision.verify_decision(*inputs)
    report, loop, handoff, dump = inputs
    for name in ("PacketDecision.ml", "PacketClightDecision.v", "packet_clight_decision.py"):
        altered = deepcopy(handoff)
        altered["source_closure"][f"tools/toolchain/{name}"] = "0" * 64
        _refuse((report, loop, altered, dump), f"source {name}")
    for field, label in (
        ("producer_revision", "revision"), ("receipt_sha256", "receipt"), ("source_closure_sha256", "source closure"),
        ("assembly_sha256", "loop replay"), ("ccomp_sha256", "loop replay"), ("clight_sha256", "dump"),
    ):
        _refuse(({**report, field: "0" * len(report[field])}, loop, handoff, dump), label)
    _refuse(({**report, "premises": loop["premises"]}, loop, handoff, dump), "premises")
    for field in ("compiler_replayed", "proof_replayed", "production_admission", "full_machine_refinement_closed"):
        _refuse(({**report, field: not report[field]}, loop, handoff, dump), "loop replay")
    for field in ("rocq", "memory", "execution", "linkage", "caller", "loop"):
        changed = deepcopy(report)
        changed[field]["statement_sha256"].popitem()
        _refuse((changed, loop, handoff, dump), "loop replay")
    _refuse(({**report, "loop": loop["loop"]}, loop, handoff, dump), "loop replay")


def _observations() -> None:
    report, loop, handoff, dump = _fixture()
    for field in ("observer_sha256", "instrumented_compiler_sha256", "compiler_sha256"):
        changed = deepcopy(report)
        changed["internal_clight"]["build"][field] = "0" * 64
        _refuse((changed, loop, handoff, dump), "observations")
    for old, new in (
        ("cast:u64", "cast:i64"), ("guards 6", "guards 5"), ("pkt#64", "dst#61"),
        ("97 rawLen#78", "97 expectedChecksum#83"), ("call $128", "call $127"), ("Checksum#81", "Checksum#80"),
        ("99 $128#128", "99 expectedChecksum#83"), ("set actualChecksum#85", "set expectedChecksum#83"),
        ("101 expectedChecksum#83", "101 actualChecksum#85"), ("if ne:", "if eq:"), ("reject skip", "skip reject"),
        ("seq\nseq\nseq", "seq\nseq"), ("94_101_result#460", "94_101_result#459"),
    ):
        changed = deepcopy(report)
        observed = changed["internal_clight"]["decision"]
        text = "\n".join(observed["nodes"]) + "\n"
        ensure(old in text, f"missing decision observation {old}")
        altered = text.replace(old, new, 1)
        digest = digest_bytes(altered.encode("ascii"))
        observed.update(nodes=altered.splitlines(), nodes_sha256=digest)
        changed["decision"]["nodes_sha256"] = digest
        _refuse((changed, loop, handoff, dump), "observations")
    report["internal_clight"]["decision"]["refused_observations"].pop()
    _refuse((report, loop, handoff, dump), "observations")


def _execution() -> None:
    report, loop, handoff, dump = _fixture()
    changes: list[Callable[[Data], object]] = [
        lambda e: e.update(guard_execution_proved=True),
        lambda e: e.update(exit_blocks_proved=True),
        lambda e: e.update(external_call_laws_proved=True),
        lambda e: e.update(source_decision_proved=False),
        lambda e: e.update(rejection_entry_memory_proved=False),
        lambda e: e.update(shortened_scrub_refused=False),
        lambda e: e["statement_sha256"].pop("checksum_rejection"),
        lambda e: e["theorem_assumptions"]["checksum_rejection"].clear(),
        lambda e: e.update(reversed_comparison_refused=1),
        lambda e: e.update(binding_sha256="0" * 64),
        lambda e: e.update(nodes_sha256="0" * 64),
        lambda e: e["unit_sha256"].update({"PacketClightDecision.v": e["proof_source_sha256"]}),
        lambda e: e["statement_sha256"].update(checksum_decision=e["statement_sha256"]["guard_arguments"]),
        lambda e: e["additional_moves"][1].update(primitive="Move32"),
        lambda e: e["additional_moves"][4]["operation"].update(payload_kind="I32"),
        lambda e: e["additional_moves"].reverse(),
        lambda e: e["checked_modules"].remove("PacketClightLoop"),
        lambda e: e["context_axioms"].append("Extra.assumption"),
        lambda e: e["theorem_assumptions"]["observed_decision"].append("compcert.riscV.Archi.ptr64"),
        lambda e: e["theorem_assumptions"]["checksum_decision"].remove("compcert.common.Events.external_functions_sem"),
    ]
    for change in changes:
        changed = deepcopy(report)
        change(changed["decision"])
        _refuse((changed, loop, handoff, dump), "execution")
    report.pop("decision")
    _refuse((report, loop, handoff, dump), "malformed")


def cases() -> list[Case]:
    return [
        Case("Q39 loop-only evidence remains valid at its pin and refuses at the decision pin", _coverage),
        Case("Q39 validator decision binds the same receipt and loop proof", _bindings),
        Case("Q39 validator decision checks widening, dispatch and branch polarity", _observations),
        Case("Q39 validator decision checks all moves and keeps guard and exit obligations open", _execution),
    ]
