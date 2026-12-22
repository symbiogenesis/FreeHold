# SPDX-License-Identifier: Apache-2.0
"""Exercise the elastic pool projection against independent byte counts and refusal codes."""

from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_pool

INDEPENDENT_CASES = True


def _reports() -> list[dict[str, Any]]:
    def usage(live: int, occupied: int, retired: int) -> dict[str, int]:
        return {"live_payload": live, "pool_payload": live - 3, "occupied_backing": occupied,
                "quarantined_backing": retired}

    return [{
        "name": name, "module_name": "BoundedPoolTrace_" + name, "accepted": True,
        "expected_accepted": code is None, "observed_accepted": code is None,
        "refusal_reason": code, "errors": [f"{name}: {reason}"] if code else [],
        "unchanged_inputs": True, "rocq_verified": True, "owned_bytes": [7, 8, 9],
        "memory": {"peak_bytes": usage(6, 32, 16), "final_bytes": final, "owned_capacity_bytes": 3,
                   "pool_backing_bytes": 32, "metadata_bytes": 176, "reservation_bytes": 211, "budget_bytes": 211},
    } for name, code, reason, final in (
        ("ElasticQuarantineFull", "ErrCapacityExhausted", "pool capacity exhausted", usage(4, 32, 16)),
        ("ElasticReaderBlocks", "ErrNotQuiescent",
         "quiescence gate blocked reclaim of slot 0 (readers=1, has_ref=False)", usage(4, 32, 16)),
        ("ElasticDrained", None, "", usage(4, 16, 0)),
        ("ElasticReused", None, "", usage(5, 32, 0)),
        ("ElasticStaleRelease", "ErrStaleGeneration", "stale generation handle gen=0, slot gen=1", usage(5, 32, 0)),
    )]


def _projection() -> None:
    full, blocked, drained, reused, stale = holdfast_pool.specs()
    steps = stale["steps"]
    ensure(full["steps"][:-1] == steps[:6] and blocked["steps"][:-1] == steps[:7]
           and drained["steps"] == steps[:9] and reused["steps"] == steps[:11], "different history prefixes")
    ensure([op["kind"] for op in steps] == [
        "alloc", "borrow_reader", "borrow_reader", "copy_to_owned", "release", "alloc",
        "end_reader", "end_reader", "reclaim", "alloc", "read", "release",
    ] and steps[-2]["handle"] == [0, 0, 1] and steps[-1]["handle"] == [0, 0, 0], "reuse or stale handle")
    summary = holdfast_pool.verify(_reports())
    ensure(summary["proof_replayed"] is summary["production_admission"] is False, "model evidence scope")


def _corruptions() -> None:
    original = _reports()

    def refuse(reports: list[dict[str, Any]], label: str) -> None:
        try:
            holdfast_pool.verify(reports)
        except ValueError:
            return
        raise AssertionError(f"accepted corrupt pool report at {label}")

    refuse(original[:-1], "missing stale release")
    refuse(original[::-1], "different order")
    for path, bad in (
        (("name",), "ElasticReused"), (("accepted",), 1), (("observed_accepted",), True),
        (("refusal_reason",), "ErrNotQuiescent"), (("errors",), []), (("owned_bytes",), [12]),
        (("rocq_verified",), False), (("memory", "metadata_bytes"), 175), (("memory", "reservation_bytes"), 210),
        (("memory", "peak_bytes", "pool_payload"), 6), (("memory", "final_bytes", "quarantined_backing"), 0),
        (("memory", "final_bytes", "occupied_backing"), 16), (("memory", "final_bytes", "live_payload"), 4.0),
    ):
        altered = deepcopy(original)
        row = altered[0]
        for field in path[:-1]:
            row = row[field]
        row[path[-1]] = bad
        refuse(altered, ".".join(path))


def cases() -> list[Case]:
    return [Case("holdfast-elastic-pool-histories", _projection),
            Case("holdfast-elastic-pool-corruptions", _corruptions)]
