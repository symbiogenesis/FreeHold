# SPDX-License-Identifier: Apache-2.0
"""Mutations of the [packet lowering inspection](../vos/holdfast_frontend.py#verify_lowering)."""

import gzip
import json
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_frontend, holdfast_pin
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]


def _fixture() -> tuple[Data, Data, bytes, Data, Data]:
    directory = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-f014b03-20261215"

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


def cases() -> list[Case]:
    return [
        Case("Q25at full C inspection binds the producer and complete receipt", _identity),
        Case("Q25at map joins addition receipts to unique authored statements", _origins),
        Case("Q25at full C checks distinguish packet and destination length comparisons", _checks),
    ]
