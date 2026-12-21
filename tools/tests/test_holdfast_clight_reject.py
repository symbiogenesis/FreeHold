# SPDX-License-Identifier: Apache-2.0
"""Controls for the [Clight rejection exits](../vos/holdfast_clight_reject.py#verify_rejections)."""

from collections.abc import Callable
from copy import deepcopy

from tests.harness import Case, ensure
from tests.test_holdfast_clight_header import Data, _fixture
from tests.test_holdfast_clight_header import _refuse as _refuse_header
from vos.holdfast_clight_reject import verify_rejections
from vos.receipts import digest_bytes


def _refuse(report: Data, handoff: Data, dump: bytes, field: str) -> None:
    try:
        verify_rejections(report, handoff, dump)
    except ValueError as error:
        ensure(field in str(error), f"expected rejection at {field}, got {error}")
    else:
        raise AssertionError(f"accepted altered rejection {field}")


def _dump() -> None:
    report, _, handoff, dump = _fixture(extended=True)
    verify_rejections(report, handoff, dump)
    for before, after, field in (
        ("*dst, struct holdfast_span_byte *pkt)", "*pkt, struct holdfast_span_byte *dst)", "parameter order"),
        ("int *$__vos_typed_57_26_result", "int $__vos_typed_57_26_result", "type"),
        ("57_25_result, 32LL", "57_25_result, 31LL", "invalidation helper"),
        ("57_26_result, 0", "57_26_result, 1", "invalidation helper"),
        ("94_19_result, 1", "94_19_result, 3", "arm 1"),
        ("94_52_result, 2", "94_52_result, 4", "arm 2"),
        ("94_84_result, 3", "94_84_result, 1", "arm 3"),
        ("94_106_result, 4", "94_106_result, 2", "arm 4"),
        ("94_110_result, 0LLU", "94_110_result, 8LLU", "arm 4"),
        ('"__vos_typed_94_116"($dst)', '"__vos_typed_94_116"($pkt)', "arm 4"),
        ("94_116_result);\n    return;", "94_116_result);\n    ;", "arm 4"),
    ):
        changed = dump.replace(before.encode(), after.encode(), 1)
        ensure(changed != dump, f"missing rejection dump control {before}")
        _refuse(report, handoff, changed, field)


def _observations() -> None:
    report, decision, handoff, dump = _fixture(extended=True)
    internal = report["internal_clight"]
    obs = internal["rejections"]
    text = "\n".join(obs["nodes"]) + "\n"
    for before, after in (
        ("seq\nseq", "seq"),
        ("#257:*struct#1 0:i64", "#257:*struct#1 8:i64"),
        ("#271:*i32 0:i32", "#271:*i32 1:i32"),
        ("#273:*i32 0:i32", "#273:*i32 1:i32"),
        ("#275:*i32 0:i32", "#275:*i32 1:i32"),
        ("reject 382", "reject 412"),
        ("reject 459!=460", "reject 459!=459"),
        ("#384:*i32 0:i32", "#384:*i32 1:i32"),
        ("#416:*i32 2:i32", "#416:*i32 3:i32"),
        ("#445:*i32 3:i32", "#445:*i32 2:i32"),
        ("#464:*i32 4:i32", "#464:*i32 1:i32"),
        (" 0:u64", " 1:u64"),
        ("#469:*struct#8 8:i64", "#469:*struct#8 0:i64"),
        ("call holdfast_span_invalidate#57", "call holdfast_span_invalidate#56"),
        ("return", "skip"),
    ):
        ensure(before in text, f"missing rejection observation {before}")
        changed = text.replace(before, after, 1)
        digest = digest_bytes(changed.encode("ascii"))
        tampered = {**obs, "nodes": changed.splitlines(), "nodes_sha256": digest}
        altered = {
            **report, "internal_clight": {**internal, "rejections": tampered},
            "rejections": {**report["rejections"], "nodes_sha256": digest},
        }
        _refuse(altered, handoff, dump, "observations")
    obs["refused_observations"].pop()
    _refuse_header((report, decision, handoff, dump), "rejection observations")


def _proof() -> None:
    report, _, handoff, dump = _fixture(extended=True)
    changes: list[Callable[[Data], object]] = [
        lambda r: r["additional_operations"][5]["operation"].update(width=4),
        lambda r: r["additional_operations"][40].update(primitive="CopyPtr"),
        lambda r: r["additional_operations"].pop(),
        lambda r: r["statement_sha256"].pop("fresh_result"),
        lambda r: r["theorem_assumptions"]["framing_to_rejection"].clear(),
        lambda r: r["theorem_assumptions"]["observed_rejections"].append("Extra.assumption"),
        lambda r: r.update(binding_sha256="0" * 64),
        lambda r: r.update(proof_source_sha256="0" * 64),
        lambda r: r.update(changed_checksum_error_refused=False),
        lambda r: r.update(shifted_permission_refused=False),
        lambda r: r.update(framing_to_rejection_proved=1),
        lambda r: r.update(success_exit_proved=True),
        lambda r: r.update(external_call_laws_proved=True),
    ]
    for change in changes:
        proof = deepcopy(report["rejections"])
        change(proof)
        _refuse({**report, "rejections": proof}, handoff, dump, "execution")


def cases() -> list[Case]:
    return [
        Case("Clight rejection exits follow the four printed guards through invalidation and return", _dump),
        Case("Clight rejection reader refuses rehashed stores, guard substitutions and skipped returns", _observations),
        Case("Clight rejection proof preserves exact operations, assumptions and the open success path", _proof),
    ]
