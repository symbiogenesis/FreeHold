# SPDX-License-Identifier: Apache-2.0
"""Mutations of the [packet operation coverage](../vos/holdfast_clight_coverage.py#verify_coverage)."""

from copy import deepcopy

from tests.harness import Case, ensure
from tests.test_holdfast_clight_header import Inputs, _fixture, _refuse
from vos import holdfast_clight_coverage as coverage
from vos import holdfast_clight_header, holdfast_handoff_census
from vos.holdfast_clight import _canonical
from vos.receipts import digest_bytes


def _covered() -> Inputs:
    """Extend the frozen rejection fixture with the same operations under a new producer revision."""
    report, decision, handoff, dump = _fixture(extended=True)
    handoff["git_revision"] = holdfast_handoff_census.COVERAGE_REVISION
    closure = handoff["source_closure"]
    closure.update(holdfast_handoff_census.COVERAGE_SOURCES)
    for record in report, decision:
        record.update(producer_revision=handoff["git_revision"], source_closure_sha256=digest_bytes(_canonical(closure)))
    report["header"]["checked_modules"].append("PacketClightCoverage")
    report["operation_coverage"] = {
        **coverage._inventory(report, dump),
        "proof_source_sha256": closure["tools/toolchain/PacketClightCoverage.v"],
        "binding_sha256": coverage._BINDING, "unit_sha256": {"PacketClightCoverage.v": coverage._UNIT},
        "statement_sha256": coverage._STATEMENTS, "theorem_assumptions": coverage._ASSUMED,
        "conditional_execution_replayed": True, "address_as_move_refused": True, "widened_scrub_refused": True,
    }
    return report, decision, handoff, dump


def _inventory() -> None:
    inputs = _covered()
    holdfast_clight_header.verify_header(*inputs)
    report, decision, handoff, dump = inputs
    table = report["operation_coverage"]
    ensure(table["rows_sha256"] == "12b3bd3566c558a921b2062796cc71a3ef2a733ee331f1e068f0c20896a68d84",
           "reconstructed operations differ from the reviewed Clight inventory")
    ensure((table["silent_stores"], table["silent_preserving"], len(table["outside_fragment"])) == (19, 186, 569),
           "wrong partition of the typed operations")
    for name in ("packet_clight_sites.py", "packet_clight_coverage.py", "PacketClightCoverage.v"):
        changed = deepcopy(handoff)
        changed["source_closure"][f"tools/toolchain/{name}"] = "0" * 64
        _refuse((report, decision, changed, dump), f"source {name}")
    del report["operation_coverage"]
    _refuse(inputs, "operation coverage")
    report["header"]["checked_modules"].pop()
    _refuse(inputs, "header execution")


def _rows() -> None:
    report, decision, handoff, dump = _covered()
    original = report["operation_coverage"]
    rows = original["rows"]
    for changed in (rows[1:], [rows[1], *rows[1:]], list(reversed(rows))):
        table = {**original, "rows": changed, "rows_sha256": digest_bytes(_canonical(changed)), "assumed": len(changed)}
        _refuse(({**report, "operation_coverage": table}, decision, handoff, dump), "operation coverage")
    for number, changes in (
        ("55_11", {"memory": "preserve"}), ("55_11", {"primitive": "WriteInt"}),
        ("55_11", {"type_theorem": "fill_operation_types"}),
        ("94_28", {"primitive": "CopyPtr", "operation": {"name": "move", "payload_kind": "Cap"}}),
        ("94_45", {"clight_signature": "i32(i32)"}), ("94_45", {"group": "header"}),
        ("60_7", {"premise": "implements_decision"}), ("81_5", {"operation_id": 6}),
        ("50_7", {"trace": "read"}), ("50_7", {"law_status": "proved", "implementation_theorem": "operation_types"}),
    ):
        table = deepcopy(original)
        row, = (row for row in table["rows"] if row["token"] == f"__vos_typed_{number}")
        row.update(changes)
        table["rows_sha256"] = digest_bytes(_canonical(table["rows"]))
        _refuse(({**report, "operation_coverage": table}, decision, handoff, dump), "operation coverage")


def _proof() -> None:
    report, decision, handoff, dump = _covered()
    table = report["operation_coverage"]
    for update in (
        {"address_as_move_refused": False}, {"widened_scrub_refused": False}, {"conditional_execution_replayed": 1},
        {"external_call_laws_proved": True}, {"assumed": 204, "discharged": 1},
        {"binding_sha256": "0" * 64}, {"unit_sha256": {}}, {"statement_sha256": {}},
        {"theorem_assumptions": {**table["theorem_assumptions"], "required_laws": []}},
        {"outside_fragment": [table["rows"][0]["token"], *table["outside_fragment"][1:]]},
        {"outside_fragment": table["outside_fragment"][:-1]},
    ):
        altered = {**report, "operation_coverage": {**table, **update}}
        _refuse((altered, decision, handoff, dump), "operation coverage")


def cases() -> list[Case]:
    return [
        Case("Clight coverage binds the full printed inventory to the joint proof", _inventory),
        Case("Clight rejects substituted laws and signatures with fresh row digests", _rows),
        Case("Clight coverage keeps the unproved operations and controls explicit", _proof),
    ]
