# SPDX-License-Identifier: Apache-2.0
"""Controls for the [complete Q39 checksum loop](../vos/holdfast_clight_loop.py#verify_loop)."""

import gzip
import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_clight_loop, holdfast_pin
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]


def _fixture() -> tuple[Data, Data, Data]:
    directory = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-1c6dced-20261215"
    return (
        json.loads(read_record(directory / "packet-loop.json"), object_pairs_hook=unique_object),
        json.loads(read_record(directory / "packet-caller.json"), object_pairs_hook=unique_object),
        json.loads(gzip.decompress(read_record(directory / "verifiedos-handoff.json.gz")), object_pairs_hook=unique_object),
    )


def _refuse(report: Data, caller: Data, handoff: Data, label: str) -> None:
    try:
        holdfast_clight_loop.verify_loop(report, caller, handoff)
    except ValueError as error:
        ensure(label in str(error), f"expected {label}, got {error}")
    else:
        raise AssertionError(f"accepted changed loop {label}")


def _inputs() -> None:
    report, caller, handoff = _fixture()
    holdfast_clight_loop.verify_loop(report, caller, handoff)
    for name in ("PacketLoop.ml", "PacketClightLoop.v", "packet_clight_loop.py"):
        altered = deepcopy(handoff)
        altered["source_closure"][f"tools/toolchain/{name}"] = "0" * 64
        _refuse(report, caller, altered, f"source {name}")
    for field, label in (
        ("source_closure_sha256", "source closure"), ("receipt_sha256", "receipt"), ("producer_revision", "revision"),
        ("ccomp_sha256", "caller replay"), ("assembly_sha256", "caller replay"), ("clight_sha256", "caller replay"),
    ):
        _refuse({**report, field: "0" * len(report[field])}, caller, handoff, label)
    for field in ("compiler_replayed", "proof_replayed", "production_admission", "full_machine_refinement_closed"):
        _refuse({**report, field: not report[field]}, caller, handoff, "caller replay")
    _refuse({**report, "premises": caller["premises"]}, caller, handoff, "premises")
    for field in ("rocq", "memory", "execution", "linkage", "caller"):
        altered = deepcopy(report)
        altered[field]["statement_sha256"].popitem()
        _refuse(altered, caller, handoff, "caller replay")
        # A standalone context audit cannot replace joint checking.
        _refuse({**report, field: caller[field]}, caller, handoff, "caller replay")


def _observations() -> None:
    report, caller, handoff = _fixture()
    for field in ("observer_sha256", "instrumented_compiler_sha256", "compiler_sha256"):
        altered = deepcopy(report)
        altered["internal_clight"]["build"][field] = "0" * 64
        _refuse(altered, caller, handoff, "observations")
    for field in ("caller", "reader"):
        altered = deepcopy(report)
        altered["internal_clight"][field]["nodes"].pop()
        _refuse(altered, caller, handoff, "observations")
    for old, new in (
        ("90:u32", "91:u32"), ("xor:u32", "add:u32"), ("set 45 0:u64", "set 45 1:u64"),
        ("4:u64)", "5:u64)"), ("skip\nbreak", "break\nskip"), ("payloadLen#74", "i#45"),
        ("read 121", "read 120"), ("holdfast_eval_0#80", "acc#79"), ("1:i32", "2:i32"),
        ("return __vos_typed_81_12_result#368", "return __vos_typed_81_10_result#366"),
        ("seq\nseq\nmove 365", "seq\nmove 365"),
    ):
        altered = deepcopy(report)
        loop = altered["internal_clight"]["loop"]
        raw = "\n".join(loop["nodes"]) + "\n"
        ensure(old in raw, f"missing loop observation {old}")
        changed = raw.replace(old, new, 1)
        digest = digest_bytes(changed.encode("ascii"))
        loop.update(nodes=changed.splitlines(), nodes_sha256=digest)
        altered["loop"]["nodes_sha256"] = digest
        _refuse(altered, caller, handoff, "observations")
    report["internal_clight"]["loop"]["refused_observations"].pop()
    _refuse(report, caller, handoff, "observations")


def _execution() -> None:
    report, caller, handoff = _fixture()
    changes: list[Callable[[Data], object]] = [
        lambda e: e.update(external_call_laws_proved=True),
        lambda e: e.update(whole_loop_proved=False),
        lambda e: e.update(changed_seed_refused=1),
        lambda e: e.update(nodes_sha256="0" * 64),
        lambda e: e.update(binding_sha256="0" * 64),
        lambda e: e.update(proof_source_sha256="0" * 64),
        lambda e: e["unit_sha256"].update({"PacketClightLoop.v": e["proof_source_sha256"]}),
        lambda e: e["statement_sha256"].update(checksum_loop=e["statement_sha256"]["observed_loop"]),
        lambda e: e["additional_moves"].reverse(),
        lambda e: e["additional_moves"][0].update(primitive="Move64"),
        lambda e: e["additional_moves"][1]["operation"].update(payload_kind="I32"),
        lambda e: e["additional_moves"].pop(),
        lambda e: e["checked_modules"].remove("PacketClightLink"),
        lambda e: e["context_axioms"].append("Extra.assumption"),
        lambda e: e["theorem_assumptions"]["observed_moves"].append("compcert.riscV.Archi.ptr64"),
        lambda e: e["theorem_assumptions"]["checksum_loop"].remove("compcert.common.Events.external_functions_sem"),
    ]
    for change in changes:
        altered = deepcopy(report)
        change(altered["loop"])
        _refuse(altered, caller, handoff, "execution")
    report.pop("loop")
    _refuse(report, caller, handoff, "malformed")


def cases() -> list[Case]:
    return [
        Case("Q39 loop binds the checksum caller and all earlier proof units", _inputs),
        Case("Q39 loop reconstructs both guards, the conditional XOR and the final return", _observations),
        Case("Q39 loop checks the remaining moves and the joint kernel context", _execution),
    ]
