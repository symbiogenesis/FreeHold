# SPDX-License-Identifier: Apache-2.0
"""Controls for the [Clight checksum branch](../vos/holdfast_clight_caller.py#verify_caller)."""

import gzip
import json
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_clight_caller, holdfast_pin
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]


def _fixture(*, extended: bool = False) -> tuple[Data, Data, Data]:
    bundle = "holdfast-q25ba-6827a59-20261221" if extended else "holdfast-q25ba-1c6dced-20261215"
    directory = find_root() / holdfast_pin.EVIDENCE_REL / bundle
    return (
        json.loads(read_record(directory / "packet-caller.json"), object_pairs_hook=unique_object),
        json.loads(read_record(directory / "packet-read.json"), object_pairs_hook=unique_object),
        json.loads(gzip.decompress(read_record(directory / "verifiedos-handoff.json.gz")), object_pairs_hook=unique_object),
    )


def _refuse(report: Data, read: Data, handoff: Data, label: str) -> None:
    try:
        holdfast_clight_caller.verify_caller(report, read, handoff)
    except ValueError as error:
        ensure(label in str(error), f"expected {label}, got {error}")
    else:
        raise AssertionError(f"accepted changed {label}")


def _inputs() -> None:
    report, read, handoff = _fixture()
    holdfast_clight_caller.verify_caller(report, read, handoff)
    for name in ("PacketCaller.ml", "PacketClightCaller.v", "PacketClightLink.v", "packet_clight_caller.py"):
        altered = deepcopy(handoff)
        altered["source_closure"][f"tools/toolchain/{name}"] = "f" * 64
        _refuse(report, read, altered, f"caller source {name}")
    _refuse({**report, "source_closure_sha256": "1" * 64}, read, handoff, "caller source closure")
    _refuse({**report, "premises": report["premises"][:-1]}, read, handoff, "caller premises")
    _refuse({**report, "producer_revision": "1" * 40}, read, handoff, "caller revision")
    _refuse({**report, "receipt_sha256": "1" * 64}, read, handoff, "caller receipt")
    for field in ("execution", "typed_temporaries", "memory", "ccomp_sha256"):
        _refuse({**report, field: None}, read, handoff, "caller read replay")
    for field in ("compiler_replayed", "proof_replayed", "production_admission", "full_machine_refinement_closed"):
        _refuse({**report, field: not report[field]}, read, handoff, "caller read replay")


def _branch() -> None:
    report, read, handoff = _fixture()
    for field in report["internal_clight"]["build"]:
        altered = deepcopy(report)
        altered["internal_clight"]["build"][field] = "f" * 64
        _refuse(altered, read, handoff, "caller observations")
    for old, new in (
        ("locals 0", "locals 1"), ("holdfast_span_read#50 1", "holdfast_span_read#50 2"),
        ("rawLen#78:u8", "rawLen#78:u64"), ("#368:u8", "#367:u8"), ("guard lt:", "guard le:"),
        ("u64(u64) i#45", "u64(u64) payloadLen#74"), ("*u8(*u8)", "*u8(*u64)"),
        ("call 121", "call 120"), ("set 80", "set 79"), ("#364:u8", "#365:u8"),
        ("(361,(362,363))", "((361,362),363)"),
    ):
        altered = deepcopy(report)
        caller = altered["internal_clight"]["caller"]
        raw = "\n".join(caller["nodes"]) + "\n"
        ensure(old in raw, f"missing observation {old}")
        changed = raw.replace(old, new)
        digest = digest_bytes(changed.encode("ascii"))
        caller.update(nodes=changed.splitlines(), nodes_sha256=digest)
        altered["caller"]["nodes_sha256"] = digest
        _refuse(altered, read, handoff, "caller observations")
    report["internal_clight"]["caller"]["refused_observations"].pop()
    _refuse(report, read, handoff, "caller observations")


def _proofs() -> None:
    report, read, handoff = _fixture()
    for section, label in (("linkage", "caller linkage"), ("caller", "caller execution")):
        for field in report[section]:
            altered = deepcopy(report)
            altered[section].pop(field)
            _refuse(altered, read, handoff, label)
        for theorem in report[section]["theorem_assumptions"]:
            altered = deepcopy(report)
            altered[section]["theorem_assumptions"][theorem].append("Extra.assumption")
            _refuse(altered, read, handoff, label)
    for field in ("external_call_laws_proved", "whole_loop_proved", "length_as_index_refused"):
        altered = deepcopy(report)
        altered["caller"][field] = int(altered["caller"][field])
        _refuse(altered, read, handoff, "caller execution")
    for index, field, replacement in (
        (2, "token", "__vos_typed_50_6"), (6, "primitive", "Load64"), (10, "primitive", "Move64"),
        (10, "operation", {"name": "move", "payload_kind": "I64"}),
    ):
        altered = deepcopy(report)
        altered["caller"]["operations"][index][field] = replacement
        _refuse(altered, read, handoff, "caller execution")
    report.pop("linkage")
    _refuse(report, read, handoff, "malformed")


def _write_bit() -> None:
    report, read, handoff = _fixture(extended=True)
    holdfast_clight_caller.verify_caller(report, read, handoff)
    legacy = _fixture()[0]["linkage"]
    for theorem in ("descriptor_reads", "descriptor_fresh"):
        altered = deepcopy(report)
        altered["linkage"]["statement_sha256"][theorem] = legacy["statement_sha256"][theorem]
        _refuse(altered, read, handoff, "caller linkage")
    report["linkage"]["unit_sha256"] = legacy["unit_sha256"]
    _refuse(report, read, handoff, "caller linkage")


def cases() -> list[Case]:
    return [
        Case("Q39 checksum branch reuses the checked reader and receipt", _inputs),
        Case("Q39 checksum branch checks declarations, guard, moves and cast", _branch),
        Case("Q39 checksum branch binds linkage, descriptor stores and dispatch assumptions", _proofs),
        Case("Q39 descriptor initialization accepts either source write bit under a shared borrow", _write_bit),
    ]
