# SPDX-License-Identifier: Apache-2.0
"""Controls for the [Q39 packet call replay](../vos/holdfast_clight_read.py#verify_read)."""

import gzip
import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_clight_read, holdfast_pin
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]


def _fixture() -> tuple[Data, Data, Data]:
    directory = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-a7980fc-20261214"
    return (
        json.loads(read_record(directory / "packet-read.json"), object_pairs_hook=unique_object),
        json.loads(read_record(directory / "packet-representation.json"), object_pairs_hook=unique_object),
        json.loads(gzip.decompress(read_record(directory / "verifiedos-handoff.json.gz")), object_pairs_hook=unique_object),
    )


def _refuse(report: Data, representation: Data, handoff: Data, label: str) -> None:
    try:
        holdfast_clight_read.verify_read(report, representation, handoff)
    except ValueError as error:
        ensure(label in str(error), f"expected {label}, got {error}")
    else:
        raise AssertionError(f"accepted changed {label}")


def _inputs() -> None:
    report, representation, handoff = _fixture()
    holdfast_clight_read.verify_read(report, representation, handoff)
    for name in ("PacketReader.ml", "PacketClightRead.v", "packet_clight_reader.py", "packet_clight_binding.py"):
        altered = deepcopy(handoff)
        altered["source_closure"][f"tools/toolchain/{name}"] = "f" * 64
        _refuse(report, representation, altered, f"reader source {name}")
    for field, label in (
        ("source_closure_sha256", "source closure"), ("receipt_sha256", "receipt"), ("producer_revision", "revision"),
        ("ccomp_sha256", "representation"), ("assembly_sha256", "representation"), ("clight_sha256", "representation"),
    ):
        _refuse({**report, field: "f" * len(report[field])}, representation, handoff, label)
    for field in ("compiler_replayed", "proof_replayed", "production_admission", "full_machine_refinement_closed"):
        _refuse({**report, field: not report[field]}, representation, handoff, "representation")
    for field in ("memory", "rocq", "typed_temporaries", "missing_deployed_evidence"):
        _refuse({**report, field: {}}, representation, handoff, "representation")
    _refuse({**report, "premises": report["premises"][:-1]}, representation, handoff, "premises")


def _observations() -> None:
    report, representation, handoff = _fixture()
    for field in report["internal_clight"]["build"]:
        altered = deepcopy(report)
        altered["internal_clight"]["build"][field] = "f" * 64
        _refuse(altered, representation, handoff, "reader observations")
    # Rehash both references to altered observations. The expression replay
    # still identifies the checked operands and the caller's argument order.
    for old, new in (
        ("idx#49:u64", "idx#48:u64"), ("0:i64", "8:i64"), ("mul:i64", "mul:u64"),
        ("((201,202),203)", "(201,(202,203))"), ("#206:u8", "#205:u8"),
        ("compartment#48 call", "compartment#49 call"), ("call #121:u8", "call #120:u8"),
        ("holdfast_span_read#50", "holdfast_span_read#51"), ("#361:*u8", "#362:*u8"),
        ("u8(u8) #121:u8", "u8(u8) #120:u8"),
    ):
        altered = deepcopy(report)
        reader = altered["internal_clight"]["reader"]
        raw = "\n".join(reader["nodes"]) + "\n"
        ensure(old in raw, f"missing packet observation {old}")
        changed = raw.replace(old, new)
        digest = digest_bytes(changed.encode("ascii"))
        reader.update(nodes=changed.splitlines(), nodes_sha256=digest)
        altered["execution"]["nodes_sha256"] = digest
        _refuse(altered, representation, handoff, "reader observations")
    report["internal_clight"]["reader"]["refused_observations"].pop()
    _refuse(report, representation, handoff, "reader observations")


def _execution() -> None:
    report, representation, handoff = _fixture()
    changes: list[Callable[[Data], object]] = [
        lambda e: e.update(external_call_laws_proved=True),
        lambda e: e.update(changed_call_result_refused=1),
        lambda e: e.update(nodes_sha256="0" * 64),
        lambda e: e.update(binding_sha256="0" * 64),
        lambda e: e.update(proof_source_sha256="0" * 64),
        lambda e: e["unit_sha256"].update({"PacketClightRead.v": e["proof_source_sha256"]}),
        lambda e: e["statement_sha256"].update(checksum_site=e["statement_sha256"]["checksum_call"]),
        lambda e: e["statement_sha256"].pop("reader_controls"),
        lambda e: e["context_axioms"].append("Extra.assumption"),
        lambda e: e["theorem_assumptions"]["observed_read"].append("compcert.riscV.Archi.ptr64"),
        lambda e: e["theorem_assumptions"].update(checksum_call=e["theorem_assumptions"]["checksum_operations"]),
        lambda e: e["theorem_assumptions"]["checksum_site"].pop(),
    ]
    for change in changes:
        altered = deepcopy(report)
        change(altered["execution"])
        _refuse(altered, representation, handoff, "reader execution")
    report.pop("execution")
    _refuse(report, representation, handoff, "malformed")


def cases() -> list[Case]:
    return [
        Case("Q39 reader shares the checked compiler, proof inputs and receipt", _inputs),
        Case("Q39 reader reconstructs helper steps, call arguments and result move", _observations),
        Case("Q39 reader checks the conditional call proof and exact assumptions", _execution),
    ]
