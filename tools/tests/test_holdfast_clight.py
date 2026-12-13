# SPDX-License-Identifier: Apache-2.0
"""Retained-packet controls for the [Q39 expression reader](../vos/holdfast_clight.py#verify)."""

import gzip
import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_clight, holdfast_pin
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]
type Inputs = tuple[Data, Data, str, Data, bytes]


def _fixture() -> Inputs:
    directory = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-724b317-20261213"
    qualification = gzip.decompress(read_record(directory / "qualification.json.gz"))
    return (
        json.loads(read_record(directory / "packet-clight.json"), object_pairs_hook=unique_object),
        json.loads(qualification, object_pairs_hook=unique_object),
        digest_bytes(qualification),
        json.loads(gzip.decompress(read_record(directory / "verifiedos-handoff.json.gz")), object_pairs_hook=unique_object),
        gzip.decompress(read_record(directory / "first_slice.light.c.gz")),
    )


def _refuse(inputs: Inputs, label: str) -> None:
    try:
        holdfast_clight.verify(*inputs)
    except ValueError as error:
        ensure(label in str(error), f"expected {label}, got {error}")
    else:
        raise AssertionError(f"accepted altered {label}")


def _bindings() -> None:
    inputs = _fixture()
    holdfast_clight.verify(*inputs)
    report, packet, receipt, handoff, dump = inputs
    for field, label in (
        ("producer_revision", "revision"), ("receipt_sha256", "receipt"), ("source_closure_sha256", "source closure"),
        ("ccomp_sha256", "compiler"), ("clight_sha256", "dump"), ("assembly_sha256", "assembly"),
    ):
        _refuse(({**report, field: "f" * len(report[field])}, packet, receipt, handoff, dump), label)
    for field in ("proof_replayed", "compiler_replayed", "production_admission", "full_machine_refinement_closed"):
        _refuse(({**report, field: not report[field]}, packet, receipt, handoff, dump), "admission status")
    for key in ("source_manifest_sha256", "symbolic_sites_sha256"):
        record = {**report["typed_record"], key: "0" * 64}
        _refuse(({**report, "typed_record": record}, packet, receipt, handoff, dump), key)
    alternate, alternate_handoff = deepcopy((packet, handoff))
    alternate_handoff["freehold_tools"]["ccomp"]["path"] = "/other/ccomp"
    program, = (row for row in alternate["compcert_sail"]["programs"] if row["name"] == "first_slice")
    program["processes"][1]["command"][0] = "/other/ccomp"
    _refuse((report, alternate, receipt, alternate_handoff, dump), "reviewed compiler path")
    # Supply a matching digest for a read with a different byte displacement.
    altered = dump.replace(b") * 1LL", b") * 2LL", 1)
    ensure(altered != dump, "missing stride")
    sha = digest_bytes(altered)
    packet["compcert_sail"]["clight_sha256"] = sha
    _refuse(({**report, "clight_sha256": sha}, packet, receipt, handoff, altered), "dump")


def _expressions() -> None:
    report, packet, receipt, handoff, dump = _fixture()

    def swap_operand(r: Data) -> None:
        packet_test, destination_test = (site["clight"] for site in r["sites"][1:])
        for key in ("temporary", "builtin", "span"):
            packet_test[key] = destination_test[key]

    def alias_identifier(r: Data) -> None:
        temps = r["typed_temporaries"]
        first, second = (temps[site["clight"]["temporary"]] for site in r["sites"][1:])
        first["value_id"] = second["value_id"]

    changes: list[tuple[str, Callable[[Data], object]]] = [
        ("guard and expression 1", swap_operand),
        ("typed producers", alias_identifier),
        ("typed producers", lambda r: r["typed_temporaries"].popitem()),
        ("guard and expression 0", lambda r: r["sites"][0]["clight"]["expression_spans"]["read_offset"].reverse()),
        ("guard and expression 0", lambda r: r["sites"][0]["guard"]["guard_theorems"].pop()),
        ("guard and expression 2", lambda r: r["sites"][2]["clight"].update(consumer="pkt.Length")),
        ("typed sites", lambda r: r["typed_record"].update(operation_count=1, matched_instruction_count=1)),
        ("typed sites", lambda r: r["typed_record"].update(matched_instruction_count=0)),
        ("stripped assembly", lambda r: r["typed_record"].update(stripped_assembly_sha256="0" * 64)),
        ("preprocessed input", lambda r: r["typed_record"].update(preprocessed_sha256="0" * 64)),
    ]
    for label, change in changes:
        altered = deepcopy(report)
        change(altered)
        _refuse((altered, packet, receipt, handoff, dump), label)


def _kernel() -> None:
    report, packet, receipt, handoff, dump = _fixture()
    _refuse(({**report, "premises": report["premises"][:-1]}, packet, receipt, handoff, dump), "premises")
    changes: list[tuple[str, Callable[[Data], object]]] = [
        ("changed_temporary_id", lambda k: k.update(changed_temporary_id_refused=1)),
        ("changed_read_stride", lambda k: k.update(changed_read_stride_refused=False)),
        ("compiler sources", lambda k: k["compiler_sources_sha256"].popitem()),
        ("kernel context", lambda k: k["context_axioms"].append("Extra.assumption")),
        ("theorem assumptions", lambda k: k["theorem_assumptions"]["checksum_read"].pop()),
        ("statements", lambda k: k["statement_sha256"].update(length_guards="0" * 64)),
        ("proof units", lambda k: k["unit_sha256"].update({"PacketAuthoredBinding.v": "f" * 64})),
    ]
    for label, change in changes:
        altered = deepcopy(report)
        change(altered["rocq"])
        _refuse((altered, packet, receipt, handoff, dump), label)


def cases() -> list[Case]:
    return [
        Case("Q39 Clight replay binds the packet, compiler, dump and development scope", _bindings),
        Case("Q39 Clight replay reconstructs temporary IDs, guards and byte spans", _expressions),
        Case("Q39 Clight replay checks the five statements, imports, assumptions and refusals", _kernel),
    ]
