# SPDX-License-Identifier: Apache-2.0
"""Project [elastic pool](elastic_pool.py#Pool) histories onto HoldFast's bounded pool.

Reader identities and retained copies belong to this client. FreeHold clears
its register holder only after both readers close. HoldFast sees a single
reclaim for the completed barrier and sweep. Its metadata budget describes
the model, leaving target layout, authority and stack measurements open.
"""

from collections.abc import Callable
from copy import deepcopy
from typing import Any

from vos import elastic_pool, revocation

type Record = dict[str, Any]


def _trials() -> list[tuple[Record, Record]]:
    pool = elastic_pool.Pool(elastic_pool.Plan(
        0, 0, 64, 32, (elastic_pool.SizeClass(16, 16),), ((64, 0), (80, 0)), 32,
    ))
    capacity = len(pool.slots)
    width = pool.plan.classes[0].length
    metadata = 32 + (40 + 32) * capacity
    initial = [7, 8, 9]
    budget = pool.plan.span + metadata + len(initial)
    lengths: dict[int, int] = {}
    readers: dict[str, elastic_pool.Grant] = {}
    owned: list[int] = []
    peak: dict[str, int] = {}
    steps: list[Record] = []
    trials: list[tuple[Record, Record]] = []

    def usage() -> dict[str, int]:
        payload = sum(lengths[s.grant.serial] for s in pool.slots if s.phase == "live" and s.grant)
        occupied = sum(width for s in pool.slots if s.phase != "free")
        retired = sum(width for s in pool.slots if s.phase not in ("live", "free"))
        return {"live_payload": payload + len(owned), "pool_payload": payload,
                "occupied_backing": occupied, "quarantined_backing": retired}

    def step(kind: str, **fields: object) -> None:
        steps.append({"kind": kind, **fields})
        for key, value in usage().items():
            peak[key] = max(peak.get(key, 0), value)

    def allocate(holder: int, data: list[int]) -> elastic_pool.Grant:
        grant = pool.allocate(holder, 0, 0)
        for offset, byte in enumerate(data):
            pool.write(grant, offset, byte)
        lengths[grant.serial] = len(data)
        step("alloc", data=data)
        return grant

    def record(name: str, refusal: str | None = None, detail: str = "", **failure: object) -> None:
        if elastic_pool.history_errors(pool.plan, pool.history):
            raise ValueError(f"{name}: invalid elastic pool history")
        accepted = refusal is None
        spec = {
            "name": name, "manifests": [{"pool_id": 0, "name": "elastic", "capacity": capacity, "slot_bytes": width}],
            "steps": steps + ([{"label": name, **failure}] if failure else []),
            "expected_accepted": accepted, "expected_refusal": refusal, "expected_owned_bytes": owned,
            "owned_capacity_bytes": len(initial), "memory_budget_bytes": budget,
        }
        report = {
            "name": name, "module_name": "BoundedPoolTrace_" + name, "accepted": True,
            "expected_accepted": accepted, "observed_accepted": accepted, "refusal_reason": refusal,
            "errors": [] if accepted else [f"{name}: {detail}"], "owned_bytes": owned,
            "unchanged_inputs": True, "rocq_verified": True,
            "memory": {
                "budget_bytes": budget, "pool_backing_bytes": pool.plan.span, "metadata_bytes": metadata,
                "owned_capacity_bytes": len(initial), "reservation_bytes": budget,
                "peak_bytes": peak.copy(), "final_bytes": usage(),
            },
        }
        trials.append((spec, report))

    def refuse(call: Callable[[], object], reason: str) -> None:
        before = deepcopy(pool, {id(pool.issuer): pool.issuer})
        try:
            call()
        except (elastic_pool.PoolError, revocation.RevocationError) as error:
            if str(error) == reason and pool == before:
                return
        raise ValueError(f"expected unchanged elastic pool on {reason}")

    old = allocate(1, initial)
    handle = [0, old.slot, 0]
    for reader in ("alice", "bob"):
        pool.live(old)
        readers[reader] = old
        step("borrow_reader", label=reader, handle=handle)
    owned = [pool.memory[old.base + i] for i in range(len(initial))]
    step("copy_to_owned", handle=handle)
    pool.release(old)
    step("release", handle=handle)
    allocate(2, [11])
    refuse(lambda: pool.allocate(3, 0, 0), "chunk class exhausted")
    record("ElasticQuarantineFull", "ErrCapacityExhausted", "pool capacity exhausted", kind="alloc", data=[12])

    for reader in ("bob", "alice"):
        if readers.pop(reader) != old:
            raise ValueError("reader grant changed during retirement")
        step("end_reader", label=reader + "_close", handle=handle)
        if readers:
            refuse(pool.barrier, "authority:register")
            record("ElasticReaderBlocks", "ErrNotQuiescent",
                   f"quiescence gate blocked reclaim of slot {old.slot} (readers={len(readers)}, has_ref=False)",
                   kind="reclaim", slot_idx=old.slot)
    pool.clear_registers(old.slot)
    pool.barrier()
    pool.sweep_begin()
    pool.sweep_end()
    step("reclaim", slot_idx=old.slot)
    record("ElasticDrained")
    new = allocate(3, [12])
    if new.slot != old.slot or new.serial == old.serial or any(pool.memory[old.base + i] for i in range(1, old.length)):
        raise ValueError("reuse did not issue a fresh zeroed slot")
    pool.live(new)
    step("read", handle=[0, new.slot, 1])
    record("ElasticReused")
    refuse(lambda: pool.release(old), "stale or foreign grant")
    record("ElasticStaleRelease", "ErrStaleGeneration", "stale generation handle gen=0, slot gen=1",
           kind="release", handle=handle)
    return trials


def specs() -> list[Record]:
    """Generate the exact ordered check-pool inputs from the host reference."""
    return [deepcopy(spec) for spec, _ in _trials()]


def _same(actual: object, expected: object) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict) and isinstance(actual, dict):
        return actual.keys() == expected.keys() and all(_same(actual[k], v) for k, v in expected.items())
    if isinstance(expected, list) and isinstance(actual, list):
        return len(actual) == len(expected) and all(_same(a, b) for a, b in zip(actual, expected, strict=True))
    return actual == expected


def verify(reports: list[Record]) -> Record:
    """Check the CLI's complete reports, including the state before each refusal."""
    expected = [report for _, report in _trials()]
    if type(reports) is not list or len(reports) != len(expected):
        raise ValueError("bounded pool report inventory differs")
    for actual, report in zip(reports, expected, strict=True):
        if not _same(actual, report):
            raise ValueError(f"bounded pool report differs for {report['name']}")
    return {
        "histories": {r["name"]: {"refusal": r["refusal_reason"], "memory": r["memory"]} for r in expected},
        "proof_replayed": False, "production_admission": False,
    }
