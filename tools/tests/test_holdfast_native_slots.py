# SPDX-License-Identifier: Apache-2.0
"""Q25iv evidence and mutations of the selected copy-service memory accesses."""

from collections.abc import Callable
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_native_slots as slots

INDEPENDENT_CASES = True


def _refuse(run: Callable[[], object], message: str) -> None:
    try:
        run()
    except ValueError as error:
        ensure(message in str(error), f"expected {message!r}, got {error}")
        return
    raise AssertionError(f"accepted {message}")


def _proof_identity() -> None:
    source, erased = "1" * 64, "2" * 64
    report = {
        "accepted": True, "scope": "stage0-schema2-copy-slot-replay", "production_admission": False,
        "source_sha256": source, "erased_ir_sha256": erased, "projection_sha256": slots._PROJECTION,
        "functions": list(slots._FUNCTIONS), "fragment": "Take: metadata reads through the reclamation guard",
        "theorems": list(slots._THEOREMS), "axioms": [],
    }
    ensure(slots.verify(report, source, erased)["slot_theorems"] == 11, "missing slot proofs")
    for key, value in (
        ("source_sha256", erased), ("erased_ir_sha256", source), ("projection_sha256", "3" * 64),
        ("theorems", list(slots._THEOREMS[:-1])), ("functions", list(slots._FUNCTIONS[:-1])),
        ("fragment", "Take"), ("axioms", ["unproved"]), ("artifact_accepted", True),
    ):
        _refuse(lambda changed=report | {key: value}: slots.verify(changed, source, erased), "inventory")
    for key, value in (("accepted", 1), ("production_admission", 0), ("production_admission", True)):
        _refuse(lambda changed=report | {key: value}: slots.verify(changed, source, erased), "development evidence")
    _refuse(lambda: slots.verify(None, source, erased), "development evidence")


def _stores_and_guard() -> None:
    def var(name: str) -> dict[str, Any]:
        return {"op": "var", "name": name}

    def number(n: int) -> dict[str, Any]:
        return {"op": "const_nat", "literal": n}

    def load(dest: str, index: int) -> dict[str, Any]:
        return {"op": "val_assign", "dst": dest,
                "expr": {"op": "mem_read", "cap": var("metaView"), "index": number(index)}}

    # Only the guard's loads and exit are needed to check the memory oracle.
    readers, state = load("readers", 13), load("state", 12)
    condition = {"op": "scalar_binary", "operator": "!=", "left": var("readers"), "right": number(0)}
    refusal = {"op": "ret", "loans_restored": True, "value": {"op": "const_bool", "literal": False}}
    guard = {"op": "branch", "cond": condition, "then": refusal, "else": {"op": "nop"}}
    statements = [{"op": "nop"}] * 11 + [readers, state, {"op": "val_assign", "dst": "tmp", "expr": number(1)}, guard]
    width = number(16)
    narrow = {"op": "cap_narrow", "cap": var("meta"), "args": [var("offset"), width],
              "bounds_checked": True, "widens_bounds": False}
    first = {"op": "mem_write", "cap": var("sub"), "index": number(12), "value": var("code")}
    second = first | {"index": number(13), "value": var("readers")}
    stores = [{"op": "cap_move", "dst": "sub", "expr": narrow}, first, second]
    functions: dict[str, dict[str, Any]] = {
        "WriteSlotStateBytes": {
            "parameters": [{"name": name, "mode": "ref" if name == "meta" else "byval"}
                           for name in ("meta", "offset", "code", "readers")],
            "result_type": "Unit", "frame": {"body": {"op": "seq", "stmts": stores}},
        },
        "Take": {"frame": {"body": {"op": "seq", "stmts": statements}}},
    }
    ensure(slots.exercise(functions) == {"stores": 2, "short_spans": 2, "reclamation": 256, "unreadable": 1},
           "missing slot comparisons")
    mutations: tuple[tuple[dict[str, Any], str, object, str], ...] = (
        (first, "value", var("readers"), "store footprint"),
        (width, "literal", 15, "slice refusal"),
        (readers["expr"], "index", number(12), "reader or state load"),
        (condition, "operator", "==", "reclamation guard"),
    )
    for target, field, value, reason in mutations:
        saved = target[field]
        target[field] = value
        _refuse(lambda: slots.exercise(functions), reason)
        target[field] = saved


def cases() -> list[Case]:
    return [
        Case("holdfast-native-slots-proof-identity", _proof_identity),
        Case("holdfast-native-slots-store-and-reclamation", _stores_and_guard),
    ]
