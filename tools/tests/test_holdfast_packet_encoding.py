# SPDX-License-Identifier: Apache-2.0
"""Exercise both packet encoders and their retained development receipt."""

import json
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.test_composition_packet import CONFIG_PATH, ROOT, _expect_packet_error
from vos import (
    asm,
    composition_packet_receipt,
    dialect,
    holdfast_handoff_census,
    holdfast_packet_encoding,
    holdfast_packet_history,
    holdfast_pin,
    holdfast_pin_replay,
    holdfast_q25ba,
    package_artifacts,
)
from vos.assembly_sources import dialect as cheriasm

INDEPENDENT_CASES = True
_EVIDENCE = ROOT / holdfast_pin.EVIDENCE_REL
_BUNDLE = _EVIDENCE / "holdfast-q25ba-b8b4875-20261229"
_PACKAGE = _EVIDENCE / "holdfast-packet-package-b8b4875-20261229"


def _linked_words() -> None:
    base = 0x80100100
    # The first instruction always skips the immediate. Its encoding must still agree.
    instructions = [
        ("beq", [0, 0, base + 8]),
        ("addi", [5, 6, -3]),
        ("cjal", [1, base]),
    ]
    rx = b"".join(dialect.encode(name, operands, base + 4 * i).to_bytes(4, "little")
                  for i, (name, operands) in enumerate(instructions))
    rows = {name: replace(dialect.TABLE[name], site="earlier source location") for name, _ in instructions}

    def compare(table: dict[str, dialect.Row]) -> int:
        return holdfast_packet_encoding._compare_words(rx, base, cheriasm.Dialect(table))

    ensure(compare(rows) == len(instructions), "PC-relative or unretired encoding omitted")
    immediate = rows["addi"]
    _expect_packet_error("encodings .* differ", lambda: compare({k: v for k, v in rows.items() if k != "addi"}),
                         "skipped instruction missing")
    _expect_packet_error("encodings .* differ", lambda: compare({**rows, "second": immediate}),
                         "ambiguous skipped instruction")
    _expect_packet_error("encodings .* differ", lambda: compare({**rows, "addi": rows["beq"]}),
                         "conflicting opcode")
    for change in (
        replace(immediate, slots=(*immediate.slots[:-1], replace(immediate.slots[-1], signed=False))),
        replace(immediate, slots=(immediate.slots[1], immediate.slots[0], immediate.slots[2])),
        replace(immediate, signature=immediate.signature[::-1]),
        replace(immediate, guard="different"),
        replace(immediate, ctor="different"),
    ):
        _expect_packet_error("encoding rule differs", lambda row=change: compare({**rows, "addi": row}),
                             "changed operand or semantic rule")


def _read(name: str) -> dict[str, Any]:
    manifest = json.loads((_BUNDLE / "manifest.json").read_bytes())
    return holdfast_pin_replay._bundle_member_json(_BUNDLE, manifest, name)


def _inputs() -> None:
    handoff = _read("verifiedos-handoff.json.gz")
    qualification = _read("qualification.json.gz")
    history = _read("protected-history.json")
    receipt = json.loads((_PACKAGE / "packet-package.json").read_bytes())
    table = holdfast_q25ba._DIALECT_TABLE
    inputs = qualification["inputs"]
    projection = holdfast_packet_encoding.projection

    def check() -> dict[str, object]:
        return projection(ROOT, receipt, handoff, qualification, history)

    expected = check()
    ensure(expected["matched_words"] == receipt["rx_bytes"] // 4, "incomplete packet extent")
    ensure(expected["holdfast_table_sha256"] == inputs[table], "unbound producer encoding table")
    with patch.dict(inputs, {table: "0" * 64}):
        _expect_packet_error("packet qualification input differs", check, "changed qualification table")
    with patch.dict(history["cases"]["full"], {"scalar_words": True}):
        _expect_packet_error("RX extent", check, "changed history length")
    with patch.dict(receipt, {"rx_sha256": "0" * 64}):
        _expect_packet_error("reviewed component", check, "changed RX")
    with patch.dict(handoff["source_closure"], {table: "0" * 64}):
        _expect_packet_error("packet qualification input differs", check, "changed closure")

    # A small live fixture has its own qualified table and reviewed text.
    base = receipt["checked_code_bases"][0]
    rx = dialect.encode("bne", [4, 5, base], base).to_bytes(4, "little")
    row = json.loads((ROOT / dialect.TABLE_PATH).read_bytes())["rows"]["bne"]
    row["site"] = "moved"
    raw = package_artifacts.canonical({"header": {"version": dialect.VERSION, "admitted": 1}, "rows": {"bne": row}})
    digest = package_artifacts.digest(raw)
    with (tempfile.TemporaryDirectory() as directory,
          patch.object(holdfast_q25ba, "_DIALECT_SHA256", digest),
          patch.object(holdfast_packet_history, "_COMPONENT", package_artifacts.digest(rx))):
        path = Path(directory) / "producer.json"
        path.write_bytes(raw)
        inputs[table] = handoff["source_closure"][table] = digest
        receipt.update(rx_sha256=package_artifacts.digest(rx), rx_bytes=len(rx))
        history["source_closure_sha256"] = package_artifacts.digest(
            holdfast_packet_history._canonical(handoff["source_closure"]))
        for case in history["cases"].values():
            case["scalar_words"] = (case["guard_pc"] - asm.TEXT_BASE + len(rx)) // 4

        def live(text: bytes = rx) -> dict[str, object]:
            return projection(ROOT, receipt, handoff, qualification, history, encoding_table=path, rx=text)

        ensure(live() == check(), "live and offline comparison metadata differ")
        _expect_packet_error("exact packet RX", lambda: live(bytes(len(rx))), "changed linked bytes")
        path.write_bytes(raw + b"\n")
        _expect_packet_error("encoding table differs", live, "unreviewed producer table")


def _retained() -> None:
    raw = (_PACKAGE / "packet-package.json").read_bytes()
    receipt = json.loads(raw)
    verification = json.loads((_PACKAGE / "verification.json").read_bytes())
    manifest = json.loads((_BUNDLE / "manifest.json").read_bytes())
    comparison = composition_packet_receipt._encoding_comparison(ROOT, receipt, _BUNDLE, manifest)
    revision = receipt["producer_revision"]
    matched = comparison["matched_words"]
    ensure(type(matched) is int and matched > verification["retired_component"]["distinct_offsets"],
           "retired sites were substituted for the whole executable")

    def compare(candidate: dict[str, Any]) -> dict[str, object]:
        return composition_packet_receipt._compare_retained_metadata(
            receipt, raw, candidate, (_PACKAGE / "recipe.json").read_bytes(), (_PACKAGE / "call-layout.json").read_bytes(),
            CONFIG_PATH, CONFIG_PATH.read_bytes(), revision, revision,
            (_BUNDLE / "protected-entry-report.json").read_bytes(), verification["protected_entry_replay"],
            package_artifacts.digest((_PACKAGE / "manifest.json").read_bytes()), verification["retired_component"],
            encoding_comparison=comparison,
        )

    validated = compare({**verification, "encoding_comparison": comparison})
    ensure(validated["encoding_words_replayed"] is False, "offline comparison claimed linked byte verification")
    _expect_packet_error("retained verification differs", lambda: compare(verification), "missing comparison")
    for key in (*comparison, "production_admission"):
        changed = {**verification, "encoding_comparison": {**comparison, key: True}}
        _expect_packet_error("retained verification differs", lambda value=changed: compare(value), key)


def _required() -> None:
    revision = holdfast_handoff_census.ROUNDTRIP_REVISION
    active = (revision, revision, b"report", {}, _BUNDLE, {})
    with (tempfile.TemporaryDirectory() as tmp,
          patch.object(composition_packet_receipt, "_active_inputs", return_value=active)):
        path = Path(tmp) / "receipt.json"
        path.write_bytes(package_artifacts.canonical({
            "q25ba_pin_revision": revision, "producer_revision": revision,
            "protected_report_sha256": package_artifacts.digest(b"report"),
        }))
        _expect_packet_error("requires --encoding-table",
                             lambda: composition_packet_receipt.verify_active(ROOT, path, path.parent),
                             "unbound active package")


def cases() -> list[Case]:
    return [
        Case("holdfast-packet-encoding-linked-words", _linked_words),
        Case("holdfast-packet-encoding-inputs", _inputs),
        Case("holdfast-packet-encoding-retained", _retained),
        Case("holdfast-packet-encoding-required", _required),
    ]
