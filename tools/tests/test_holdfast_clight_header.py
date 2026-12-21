# SPDX-License-Identifier: Apache-2.0
"""Adversarial checks for the [packet header replay](../vos/holdfast_clight_header.py#verify_header)."""

import gzip
import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_clight_header, holdfast_pin
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]
type Inputs = tuple[Data, Data, Data, bytes]


def _fixture(*, extended: bool = False) -> Inputs:
    bundle = "holdfast-q25ba-6827a59-20261221" if extended else "holdfast-q25ba-e817759-20261220"
    root = find_root() / holdfast_pin.EVIDENCE_REL / bundle
    return (
        json.loads(read_record(root / "packet-header.json"), object_pairs_hook=unique_object),
        json.loads(read_record(root / "packet-decision.json"), object_pairs_hook=unique_object),
        json.loads(gzip.decompress(read_record(root / "verifiedos-handoff.json.gz")), object_pairs_hook=unique_object),
        gzip.decompress(read_record(root / "first_slice.light.c.gz")),
    )


def _refuse(inputs: Inputs, field: str) -> None:
    try:
        holdfast_clight_header.verify_header(*inputs)
    except ValueError as error:
        ensure(field in str(error), f"expected refusal at {field}, got {error}")
    else:
        raise AssertionError(f"accepted changed header {field}")


def _identity() -> None:
    inputs = _fixture()
    holdfast_clight_header.verify_header(*inputs)
    report, decision, handoff, dump = inputs
    for name in ("PacketHeader.ml", "PacketClightHeader.v", "packet_clight_header.py"):
        changed = deepcopy(handoff)
        changed["source_closure"][f"tools/toolchain/{name}"] = "0" * 64
        _refuse((report, decision, changed, dump), f"source {name}")
    for key, field in (("receipt_sha256", "receipt"), ("producer_revision", "revision"),
                       ("source_closure_sha256", "source closure"), ("clight_sha256", "dump"),
                       ("ccomp_sha256", "decision replay")):
        _refuse(({**report, key: "0" * len(report[key])}, decision, handoff, dump), field)
    _refuse(({**report, "premises": decision["premises"]}, decision, handoff, dump), "premises")
    _refuse(({**report, "production_admission": True}, decision, handoff, dump), "decision replay")
    report["decision"]["statement_sha256"].pop("checksum_decision")
    _refuse(inputs, "decision replay")


def _rehash(inputs: Inputs, section: str, substitutions: tuple[tuple[str, str], ...]) -> None:
    report, decision, handoff, dump = inputs
    for before, after in substitutions:
        altered = deepcopy(report)
        obs = altered["internal_clight"][section]
        text = "\n".join(obs["nodes"]) + "\n"
        ensure(before in text, f"missing {section} observation {before}")
        changed = text.replace(before, after, 1)
        digest = digest_bytes(changed.encode("ascii"))
        obs.update(nodes=changed.splitlines(), nodes_sha256=digest)
        altered[section]["nodes_sha256"] = digest
        _refuse((altered, decision, handoff, dump), f"{section} observations")


def _reads() -> None:
    inputs = _fixture()
    report, decision, handoff, dump = inputs
    _rehash(inputs, "header", (
        (" 2:u64", " 3:u64"), (" 1:u64", " 0:u64"), ("pkt#64", "dst#61"),
        ("holdfast_span_read#50", "holdfast_span_read#51"), ("$125#125", "$124#124"),
        ("set flags#84", "set rawLen#78"), ("cast:u8", "cast:i8"),
        ("seq\nseq", "seq"), ("before payloadLen#74:u64", "before payloadLen#74:u32"),
    ))
    bad_dump = dump.replace(b"94_39_result, 2LLU", b"94_39_result, 3LLU", 1)
    ensure(bad_dump != dump, "missing printed checksum index")
    pair = [{**part, "clight_sha256": digest_bytes(bad_dump)} for part in (report, decision)]
    _refuse((pair[0], pair[1], handoff, bad_dump), "read sequence")
    report["internal_clight"]["header"]["refused_observations"].pop()
    _refuse((report, decision, handoff, dump), "observations")


def _proof() -> None:
    report, decision, handoff, dump = _fixture()
    changes: list[Callable[[Data], object]] = [
        lambda h: h.update(header_reads_proved=1),
        lambda h: h.update(length_widening_proved=False),
        lambda h: h.update(guard_execution_proved=True),
        lambda h: h.update(exit_blocks_proved=True),
        lambda h: h.update(external_call_laws_proved=True),
        lambda h: h.update(checksum_as_flags_index_refused=False),
        lambda h: h["additional_moves"][1].update(primitive="Move32"),
        lambda h: h["additional_moves"].reverse(),
        lambda h: h["statement_sha256"].pop("header_execution"),
        lambda h: h["theorem_assumptions"]["header_to_decision"].clear(),
        lambda h: h["theorem_assumptions"]["observed_header"].append("Extra.assumption"),
        lambda h: h["context_axioms"].pop(),
        lambda h: h["checked_modules"].remove("PacketClightDecision"),
        lambda h: h.update(binding_sha256="0" * 64),
    ]
    for change in changes:
        altered = deepcopy(report)
        change(altered["header"])
        _refuse((altered, decision, handoff, dump), "execution")


def _framing() -> None:
    inputs = _fixture(extended=True)
    holdfast_clight_header.verify_header(*inputs)
    _rehash(inputs, "guards", (
        (",8:u64)", ",7:u64)"), (",4:u64)", ",3:u64)"), ("holdfast_span_disjoint#60", "holdfast_span_disjoint#50"),
        ("not:i32(", "cast:i32("), ("86:u32", "85:u32"), ("flags#84", "magic#82"),
        ("reject 412", "reject 441"), ("425:u64,4:u64", "425:u64,5:u64"),
        ("gt:i32(__vos_typed_94_77", "lt:i32(__vos_typed_94_77"), ("16:i64", "8:i64"),
    ))
    _rehash(inputs, "disjoint", (
        ("16:i64", "8:i64"), ("8:i64", "0:i64"), ("if eq", "if le"), ("if le", "if lt"),
        ("return le", "return lt"), ("sub:u64", "add:u64"), ("sub:u64(__vos_typed_60_28", "sub:u64(__vos_typed_60_31"),
    ))
    _rehash(inputs, "fill", (
        ("skip\nbreak", "break\nskip"), ("mul:i64", "add:i64"), ("1:i64)", "2:i64)"),
        ("void(*u8,u8)", "void(*u8,u64)"), ("dst#61", "pkt#64"), ("0:u64 8:u64", "0:u64 7:u64"),
        ("cast:u8(0:u32)", "cast:u8(1:u32)"), ("\nheader", "\nskip\nheader"),
    ))


def _composition() -> None:
    report, decision, handoff, dump = _fixture(extended=True)
    for name in ("PacketClightLink.v", "PacketFill.ml", "packet_clight_disjoint.py", "PacketClightGuards.v"):
        changed = deepcopy(handoff)
        changed["source_closure"][f"tools/toolchain/{name}"] = "0" * 64
        _refuse((report, decision, changed, dump), f"source {name}")
    for section, theorem, flag in (
        ("guards", "guard_execution", "disjoint_helper_proved"),
        ("disjoint", "disjoint_execution", "touching_refused_mutant"),
        ("fill", "framing_to_decision", "framing_to_decision_proved"),
    ):
        altered = deepcopy(report)
        altered["internal_clight"][section]["refused_observations"].pop()
        _refuse((altered, decision, handoff, dump), f"{section} observations")
        for update in (
            {flag: not report[section][flag]}, {"external_call_laws_proved": True},
            {"binding_sha256": "0" * 64}, {"unit_sha256": {}}, {"statement_sha256": {}},
            {"additional_operations": report[section]["additional_operations"][:-1]},
        ):
            part = {**report[section], **update}
            _refuse(({**report, section: part}, decision, handoff, dump), f"{section} execution")
        altered = deepcopy(report)
        altered[section]["theorem_assumptions"][theorem].clear()
        _refuse((altered, decision, handoff, dump), f"{section} execution")
    changed = deepcopy(report)
    changed["fill"]["additional_operations"][-1]["operation"]["width"] = 8
    _refuse((changed, decision, handoff, dump), "fill execution")
    report["header"]["checked_modules"].remove("PacketClightGuards")
    _refuse((report, decision, handoff, dump), "header execution")


def cases() -> list[Case]:
    return [
        Case("Clight header and decision share the compiler receipt and proof inputs", _identity),
        Case("Clight header reads match the printed indices, casts and move targets", _reads),
        Case("Clight header proofs preserve the joint context and open obligations", _proof),
        Case("Clight framing reconstructs both gap tests, the scrub and all guard exits", _framing),
        Case("Clight framing depends on the reviewed controls, operations and joint proofs", _composition),
    ]
