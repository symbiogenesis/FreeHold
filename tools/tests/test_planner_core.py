# SPDX-License-Identifier: Apache-2.0
"""Replay the FreeHold constraints outside the interval placement interface."""

import copy
from unittest.mock import patch

from tests.harness import Case, ensure
from vos.planner import _packing, _pool_bounds, _search, core


def _fixed_views() -> None:
    instance = core.parse_instance({
        "name": "split lifetimes",
        "pools": [{"id": "main", "capacity": 7, "reserved": [[0, 1]]}, {"id": "aux", "capacity": 2}],
        "buffers": [
            {"id": "backing", "size": 4, "allowed_pools": ["main"], "intervals": [[0, 1], [3, 4]]},
            {"id": "view", "size": 2, "allowed_pools": ["main"], "intervals": [[1, 2]],
             "alias_of": "backing", "alias_offset": 1, "fixed_offset": 4, "alignment": 2},
            {"id": "reuse", "size": 4, "allowed_pools": ["main"], "intervals": [[2, 3]]},
            {"id": "remote", "size": 2, "allowed_pools": ["main", "aux"], "fixed_pool": "aux"},
        ],
    })
    rows = core.solve(instance, work_budget=100)["placement"]
    ensure(rows is not None and not core.check_placement(instance, rows), "richer layout must be feasible")
    ensure(rows[0]["offset"] == 3 and rows[1]["offset"] == 4 and rows[3]["pool"] == "aux",
           "a pinned view constrains its backing and the pool pin must survive")
    for index, delta in ((0, {"offset": 2}), (1, {"offset": 3}), (2, {"offset": 0}), (3, {"pool": "main"})):
        changed = copy.deepcopy(rows)
        changed[index].update(delta)
        ensure(bool(core.check_placement(instance, changed)), "discarded alias, reservation or location")


def _cached_conflicts() -> None:
    instance = core.parse_instance({
        "name": "moving backing",
        "pools": [{"id": "a", "capacity": 3, "reserved": [[0, 1]]},
                  {"id": "b", "capacity": 3}, {"id": "c", "capacity": 2}],
        "buffers": [
            {"id": "fixed", "size": 2, "allowed_pools": ["a", "c"], "fixed_pool": "c", "fixed_offset": 0},
            {"id": "backing", "size": 2, "allowed_pools": ["a", "b"], "intervals": [[0, 1]]},
            {"id": "view", "size": 1, "allowed_pools": ["a", "b"], "intervals": [[1, 2]],
             "alias_of": "backing", "alias_offset": 1},
            {"id": "reuse", "size": 2, "allowed_pools": ["b", "c"], "intervals": [[1, 2]]},
        ],
        "conflicts": [["fixed", "reuse"]],
    })
    limits = {p.id: p.capacity for p in instance.pools}
    with patch.object(_search, "_blocked", wraps=_search._blocked) as blocked:
        short = _search.exact(instance, limits, None, 1)
        ensure(not short.complete and not blocked.called,
               "the first two families cannot share a pool and the third is unreached")
        full = _search.exact(instance, limits, None, 100)
        ensure(blocked.call_count == 2, "each possible predecessor of reuse needs one conflict calculation")
    ensure(full.complete and full.placement is not None and not core.check_placement(instance, full.placement),
           "the checked layout must respect the live view and the explicit conflict")
    ensure([(row["pool"], row["offset"]) for row in full.placement or []]
           == [("c", 0), ("b", 1), ("b", 2), ("b", 0)],
           "moving the backing from a to b must shift its live view past the reused bytes")
    for budget in range(full.work + 2):
        with patch.object(_search, "_OBSTACLE_LIMIT", 0):
            expected = _search.exact(instance, limits, None, budget)
        ensure(_search.exact(instance, limits, None, budget) == expected,
               f"conflict caching changed bounded search at budget {budget}")


def _component_guard() -> None:
    instance = core.parse_instance({
        "name": "preserve pool ceilings", "pools": [{"id": p, "capacity": 4} for p in "ab"],
        "buffers": [{"id": "item", "size": 1, "allowed_pools": ["a", "b"]}],
    })
    baseline = [{"id": "item", "pool": "a", "offset": 3}]
    candidate = [{"id": "item", "pool": "b", "offset": 0}]
    result = core.plan(instance, baseline, candidates=[candidate])
    ensure(result["placement"] == baseline and result["evidence"]["rejected"],
           "the second pool cannot grow even to shrink the total")
    ensure(core.verify_evidence(instance, result)["status"] == "checked feasible", "cannot replay baseline")
    result["evidence"]["baseline_pool_heights"]["b"] = False
    ensure(core.verify_evidence(instance, result)["status"] == "unknown", "boolean stood in for zero")


def _exhaustion() -> None:
    instance = core.parse_instance({
        "name": "five-cycle", "pools": [{"id": "main", "capacity": 2}],
        "buffers": [{"id": str(i), "size": 1, "allowed_pools": ["main"]} for i in range(5)],
        "conflicts": [[str(i), str((i + 1) % 5)] for i in range(5)],
    })
    ensure(core.solve(instance, work_budget=1)["evidence"]["status"] == "unknown",
           "failed greedy search alone cannot exclude a fit")
    result = core.solve(instance, work_budget=100, replay_budget=32)
    ensure(result["placement"] is None and result["evidence"]["status"] == "checked infeasible",
           "finite exclusion was lost")
    ensure(core.verify_evidence(instance, result, work_budget=31)["status"] == "unknown",
           "a truncated replay certified infeasibility")
    ensure(core.verify_evidence(instance, result, work_budget=32)["status"] == "checked infeasible",
           "all 32 offset assignments must suffice")


def _aligned_bound() -> None:
    instance = core.parse_instance({
        "name": "reserved byte", "pools": [{"id": "main", "capacity": 4, "reserved": [[1, 2]]}],
        "buffers": [{"id": "item", "size": 2, "allowed_pools": ["main"], "intervals": [[0, 1]]}],
    })
    result = core.solve(instance, work_budget=2, certify=True, replay_budget=0)
    with patch.object(_packing, "discover", side_effect=AssertionError("rediscovered alignment")):
        verified = core.verify_evidence(instance, result, work_budget=0)
        ensure(verified["status"] == "checked optimal" and
               verified["certificate"]["witnesses"][0]["packing"] == "subset-v1",
               "the reserved byte splits the only smaller address range")
        result["evidence"]["certificate"]["witnesses"][0]["tick"] = 1
        ensure(core.verify_evidence(instance, result)["status"] == "unknown",
               "replay accepted a non-live witness")


def _pool_bound() -> None:
    instance = core.parse_instance({
        "name": "two capacities", "pools": [{"id": p, "capacity": 3} for p in "ab"],
        "buffers": [{"id": name, "size": 2, "allowed_pools": ["a", "b"], "intervals": [[0, 1]]}
                    for name in "xyz"],
    })
    result = core.solve(instance, work_budget=100, replay_budget=0)
    with patch.object(_pool_bounds, "lower_bound", side_effect=AssertionError("rediscovered ticks")):
        verified = core.verify_evidence(instance, result, work_budget=0)
        ensure(verified["status"] == "checked infeasible" and verified["certificate"]["method"] == _pool_bounds.DP,
               "two three-byte pools cannot each hold more than one simultaneous two-byte extent")
        result["evidence"]["certificate"]["ticks"] = [False]
        ensure(core.verify_evidence(instance, result)["status"] == "unknown", "accepted a boolean tick")


def cases() -> list[Case]:
    return [
        Case("fixed views, substituted lifetimes and reservations", _fixed_views),
        Case("cached conflicts across pool and offset changes", _cached_conflicts),
        Case("componentwise non-regression and replay", _component_guard),
        Case("bounded search and exact finite exclusion", _exhaustion),
        Case("aligned extent witness replay", _aligned_bound),
        Case("independent pool assignment bound", _pool_bound),
    ]
