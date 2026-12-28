# SPDX-License-Identifier: Apache-2.0
"""Mutations of the [packet lowering inspection](../vos/holdfast_frontend.py#verify_lowering)."""

import gzip
import json
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from tests.retained import HOLDFAST_FIXTURES
from vos import holdfast_frontend, holdfast_handoff_census
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]


def _fixture() -> tuple[Data, Data, bytes, Data, Data]:
    directory = HOLDFAST_FIXTURES / "q25ba-f6581d8-20261215"

    def load(name: str) -> Data:
        raw = read_record(directory / name)
        return json.loads(gzip.decompress(raw) if name.endswith(".gz") else raw, object_pairs_hook=unique_object)

    return (
        load("frontend.json"), load("packet-lowering.json.gz"), gzip.decompress(read_record(directory / "packet-full.c.gz")),
        load("verifiedos-handoff.json.gz"), load("qualification.json.gz"),
    )


def _encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _refuse(frontend: Data, doc: Data, emitted: bytes, handoff: Data, packet: Data, reason: str) -> None:
    # Recompute the publication digest so the semantic checks have to detect the mutation.
    binding = doc["binding"]
    binding.pop("snapshot_sha256")
    binding["snapshot_sha256"] = digest_bytes(_encode(doc))
    try:
        holdfast_frontend.verify_lowering(frontend, _encode(doc), emitted, handoff, packet)
    except ValueError as error:
        ensure(reason in str(error), f"expected {reason}, got {error}")
    else:
        raise AssertionError(f"accepted altered {reason}")


def _identity() -> None:
    frontend, doc, emitted, handoff, packet = _fixture()
    summary = holdfast_frontend.verify_lowering(frontend, _encode(doc), emitted, handoff, packet)
    uses = summary["guard_lines"]
    ensure(isinstance(uses, list) and len(set(uses)) == summary["guarded_additions"] == 3
           and uses == sorted(uses) and summary["production_admission"] is False, "missing individual C addition lines")
    _refuse(frontend, doc, b" " + emitted, handoff, packet, "full lowering identity")
    _refuse(frontend, {**doc, "complete": 1}, emitted, handoff, packet, "lowering status")
    updated = deepcopy(doc)
    updated["receipt"]["erased_proof_sites"].pop()
    _refuse(frontend, updated, emitted, handoff, packet, "full lowering receipt")
    for dependency in ("holdfast-parser", "ocamlrun", "tools/toolchain/sync_lowering.py"):
        updated = deepcopy(doc)
        producer = updated["binding"]["producer"]
        producer["dependencies"][dependency] = "0" * 64
        producer.pop("version")
        producer["version"] = digest_bytes(_encode(producer))
        _refuse(frontend, updated, emitted, handoff, packet, "lowering producer")

    # Changing the producer revision cannot authorize the same bytecode inspection.
    handoff["git_revision"] = packet["producer_revision"] = holdfast_handoff_census.PACKET_EXECUTION_REVISION
    _refuse(frontend, doc, emitted, handoff, packet, "parser input inventory")


def _origins() -> None:
    frontend, doc, emitted, handoff, packet = _fixture()
    changed = deepcopy(frontend)
    changed["examples"][0]["partial_word_guards"][0].update(c_start_line=1, c_end_line=1)
    _refuse(changed, doc, emitted, handoff, packet, "mapped frontend guard")
    changed = deepcopy(doc)
    for owner in (changed["receipt"], changed["lowering"]):
        # The two length additions map to one branch but have distinct source offsets.
        first, second = [row for row in owner["operation_receipts"]
                         if row["declaration"] == "PrepareAndValidatePacket" and row["holdfast_op"].endswith("add_no_overflow")]
        first.update(second)
    _refuse(frontend, changed, emitted, handoff, packet, "mapped addition receipt")
    for key, value, reason in (
        ("rule_family", "branch", "mapped statement"),
        ("source_span", [0, 1], "missing or ambiguous addition statement"),
    ):
        changed, report = deepcopy(doc), deepcopy(frontend)
        update = next(row for row in changed["source_map"]
                      if row["declaration"] == "ComputePacketChecksum" and row["rule_family"] == "write")
        update[key] = value
        for rec in (changed, changed["binding"], changed["receipt"], report["examples"][0]):
            rec["source_map_sha256"] = digest_bytes(_encode(changed["source_map"]))
        _refuse(report, changed, emitted, handoff, packet, reason)


def _checks() -> None:
    frontend, doc, emitted, handoff, packet = _fixture()
    for old, new, reason in (
        (b"(4UL) + (i)", b"(5UL) + (i)", "checksum read"),
        (b"(hf_tmp_3) > (pkt->length)", b"(hf_tmp_3) > (dst->length)", "length checks"),
        (b"(hf_tmp_5) > (dst->length)", b"(hf_tmp_3) > (dst->length)", "length checks"),
        (b"if (!hf_tmp_6)", b"if (hf_tmp_6)", "length checks"),
    ):
        ensure(emitted.count(old) == 1, f"ambiguous full C mutation {old}")
        altered = emitted.replace(old, new)
        for owner in (doc, doc["binding"], doc["receipt"], frontend["examples"][0]):
            owner["lowered_c_sha256"] = digest_bytes(altered)
        _refuse(frontend, doc, altered, handoff, packet, reason)


def _runtime_packet_additions() -> None:
    frontend, doc, emitted, handoff, packet = _fixture()
    handoff["git_revision"] = packet["producer_revision"] = holdfast_handoff_census.PACKET_SUCCESS_REVISION
    for guard in frontend["examples"][0]["partial_word_guards"]:
        guard.update(c_primitive="unsigned long", rocq_theorem="RuntimePrimitives.wrapping_in_range")
    for owner in (doc["receipt"], doc["lowering"]):
        for row in owner["operation_receipts"]:
            if row["holdfast_op"] == "PacketSpanLayout.packet_usize_add_no_overflow":
                row.update(holdfast_op="usize", c_symbol="unsigned long",
                           rocq_theorem="RuntimePrimitives.wrapping_in_range")
    doc["binding"].pop("snapshot_sha256")
    doc["binding"]["snapshot_sha256"] = digest_bytes(_encode(doc))
    summary = holdfast_frontend.verify_lowering(frontend, _encode(doc), emitted, handoff, packet)
    ensure(summary["guarded_additions"] == 3, "every authored addition must bind to its runtime operation")

    changed = deepcopy(doc)
    for owner in (changed["receipt"], changed["lowering"]):
        additions = [row for row in owner["operation_receipts"] if row["holdfast_op"] == "usize"]
        additions[1].update(additions[2])
    _refuse(frontend, changed, emitted, handoff, packet, "mapped addition receipt")
    changed = deepcopy(doc)
    for owner in (changed["receipt"], changed["lowering"]):
        next(row for row in owner["operation_receipts"] if row["holdfast_op"] == "usize")["c_symbol"] = "unsigned int"
    _refuse(frontend, changed, emitted, handoff, packet, "mapped addition receipt")


def _runtime_copy_arithmetic() -> None:
    frontend, *_ = _fixture()
    example = frontend["examples"][1]
    directory = HOLDFAST_FIXTURES / "q25bb-f6581d8-20261215"
    qualification = json.loads(read_record(directory / "holdfast-qualification.json"), object_pairs_hook=unique_object)
    lowered = qualification["source_example"]["lowered_receipt"]
    operations = lowered["operation_receipts"]
    for row in operations:
        if row["holdfast_op"] == "PacketSpanLayout.packet_usize_add_no_overflow":
            row.update(holdfast_op="usize", c_symbol="unsigned long", rocq_theorem="RuntimePrimitives.wrapping_in_range")
        if row["holdfast_op"] == "u32.CheckedShiftRight":
            row["c_symbol"] = "holdfast_sync_shiftright_u32"
    for guard in example["partial_word_guards"]:
        if guard["operator"] == "+":
            guard.update(c_primitive="unsigned long", rocq_theorem="RuntimePrimitives.wrapping_in_range")
    ensure(holdfast_frontend._copy(example, lowered, runtime_arithmetic=True) == 19,
           "the new shared primitive must cover both guarded copy operators")

    guard = next(guard for guard in example["partial_word_guards"] if guard["operator"] == "+")
    guard.update(operator="*", guard_obligation="representable_product_in_range")
    try:
        holdfast_frontend._copy(example, lowered, runtime_arithmetic=True)
    except ValueError as error:
        ensure("copy guarded operations" in str(error), f"unexpected copy refusal {error}")
    else:
        raise AssertionError("shared copy runtime primitive hid an altered proof obligation")


def cases() -> list[Case]:
    return [
        Case("Q25at full C inspection binds the producer and complete receipt", _identity),
        Case("Q25at map joins addition receipts to unique authored statements", _origins),
        Case("Q25at full C checks distinguish packet and destination length comparisons", _checks),
        Case("Q25at runtime arithmetic receipt keeps each packet addition bound", _runtime_packet_additions),
        Case("Q25at runtime arithmetic receipt distinguishes the copy proof obligations", _runtime_copy_arithmetic),
    ]
