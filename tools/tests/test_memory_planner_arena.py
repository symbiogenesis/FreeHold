# SPDX-License-Identifier: Apache-2.0
"""Offline [arena trial](../../docs/implementation/portable-memory-planner.md#holdfast-placement-interchange-trial)."""

import hashlib
import itertools
import json
import tempfile
from pathlib import Path
from typing import Any

from tests.harness import Case, ensure
from tests.test_memory_planner_cli import invoke
from vos.planner import core as planner


def _instance(reuse: int = 5) -> dict[str, Any]:
    digest = hashlib.sha256(b"local two-scenario fixture").hexdigest()
    return {
        "name": "cancel-and-drain",
        "pools": [{"id": "arena", "capacity": 12}],
        "buffers": [
            {"id": "b0", "size": 4, "alignment": 4, "allowed_pools": ["arena"], "intervals": [[0, 5]]},
            {"id": "b1", "size": 3, "alignment": 1, "allowed_pools": ["arena"], "intervals": [[2, 4]]},
            {"id": "b2", "size": 4, "alignment": 4, "allowed_pools": ["arena"], "intervals": [[reuse, 6]]},
        ],
        "assumptions": [f"Event contract SHA256 {digest}", "Grant release requires device quiescence."],
    }


def _layout(transfer: int, concurrent: int, scratch: int) -> planner.Placement:
    return [{"id": f"b{i}", "pool": "arena", "offset": offset}
            for i, offset in enumerate((transfer, concurrent, scratch))]


def _interchange() -> None:
    raw = _instance()
    expected = _layout(0, 4, 0)
    with tempfile.TemporaryDirectory() as directory:
        instance = Path(directory) / "instance.json"
        proposal = Path(directory) / "proposal.json"
        instance.write_text(json.dumps(raw), encoding="utf-8")
        for rows in itertools.permutations(expected):
            proposal.write_text(json.dumps(rows), encoding="utf-8")
            code, checked = invoke(["check", "--instance", str(instance), "--candidate", str(proposal)])
            ensure(code == 0 and checked["placement"] == expected, "placement must follow instance IDs")
        code, solved = invoke(["solve", "--instance", str(instance), "--work-budget", "1"])
        ensure(code == 0 and solved["placement"] == expected, "native first fit must reuse the released span")
        result = Path(directory) / "result.json"
        result.write_text(json.dumps(solved), encoding="utf-8")
        code, replay = invoke(["verify", "--instance", str(instance), "--evidence", str(result)])
        ensure(code == 0 and replay["evidence"]["status"] == "checked feasible", "arena replay failed")
        ensure(replay["evidence"]["assumptions"][-2:] == raw["assumptions"], "replay needs both caller assumptions")
        for index in range(2):
            changed = _instance()
            del changed["assumptions"][index]
            stale = planner.verify_evidence(planner.parse_instance(changed), solved)
            ensure(stale["status"] == "unknown", "changed contract reused the original evidence")
        # b0 and b2 have equal offsets. Duplicating b0 preserves all coordinates.
        duplicate = [expected[0], expected[1], expected[0]]
        findings = planner.check_placement(planner.parse_instance(raw), duplicate)
        ensure("identity: duplicate b0" in findings and "identity: missing b2" in findings,
               "coordinates alone cannot identify a reused slot")
        proposal.write_text(json.dumps(solved["placement"]), encoding="utf-8")
        instance.write_text(json.dumps(_instance(4)), encoding="utf-8")
        code, refused = invoke(["check", "--instance", str(instance), "--candidate", str(proposal)])
        ensure(code == 1 and refused["evidence"]["findings"] == ["overlap: b0/b2"],
               "reusing the transfer bytes on the release tick must fail")


def _occupancy() -> None:
    for reuse in (4, 5):
        model = planner.parse_instance(_instance(reuse))
        for transfer, concurrent, scratch in itertools.product(range(13), repeat=3):
            occupied = set(range(transfer, transfer + 4))
            other = set(range(concurrent, concurrent + 3))
            reclaimed = set(range(scratch, scratch + 4))
            # b1 runs in both scenarios. Only the cancelled grant persists through tick 4.
            legal = (transfer % 4 == scratch % 4 == 0
                     and max(occupied | other | reclaimed) < 12
                     and occupied.isdisjoint(other)
                     and (reuse == 5 or occupied.isdisjoint(reclaimed)))
            layout = _layout(transfer, concurrent, scratch)
            ensure((not planner.check_placement(model, layout)) == legal,
                   f"arena occupancy disagrees at reuse tick {reuse} for {layout}")


def cases() -> list[Case]:
    return [Case("arena interchange and event assumptions", _interchange),
            Case("arena offsets before and after release", _occupancy)]
