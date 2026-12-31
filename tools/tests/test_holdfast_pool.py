# SPDX-License-Identifier: Apache-2.0
"""Exercise the elastic pool projection against independent byte counts and refusal codes."""

from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import elastic_pool, holdfast_handoff_census, holdfast_pool

INDEPENDENT_CASES = True


_OLD = holdfast_handoff_census.PACKET_EXECUTION_REVISION
_CURRENT = holdfast_handoff_census.SENTRY_REVISION


def _reports(*, extended: bool = False, same_holder: bool = False) -> list[dict[str, Any]]:
    def usage(live: int, occupied: int, retired: int) -> dict[str, int]:
        return {"live_payload": live, "pool_payload": live - 3, "occupied_backing": occupied,
                "quarantined_backing": retired}

    cases = [
        ("ElasticQuarantineFull", "ErrCapacityExhausted", "pool capacity exhausted", usage(4, 32, 16)),
        ("ElasticReaderBlocks", "ErrNotQuiescent",
         "quiescence gate blocked reclaim of slot 0 (readers=1, has_ref=False)", usage(4, 32, 16)),
        ("ElasticDrained", None, "", usage(4, 16, 0)),
        ("ElasticReused", None, "", usage(5, 32, 0)),
        ("ElasticStaleRelease", "ErrStaleGeneration", "stale generation handle gen=0, slot gen=1", usage(5, 32, 0)),
    ]
    if extended:
        cases.insert(1, ("ElasticRetiredBorrow", "ErrInvalidSlot", "slot 0 is not live (quarantined)", usage(4, 32, 16)))
        cases.insert(3, ("ElasticDoubleClose", "ErrNoActiveReader", "slot 0 has zero active readers", usage(4, 32, 16)))
        cases.extend([
            ("ElasticStaleClose", "ErrStaleGeneration", "stale generation handle gen=0, slot gen=1", usage(5, 32, 0)),
            ("ElasticReaderBlocksWrite", "ErrNotQuiescent", "slot 0 still has readers or references", usage(5, 32, 0)),
            ("ElasticSecondDrain", None, "", usage(4, 16, 0)),
        ])
    if same_holder:
        cases.extend([
            ("ElasticSameHolderWrite", "ErrNotQuiescent", "slot 0 still has readers or references", usage(5, 32, 0)),
            ("ElasticSameHolderReclaim", "ErrNotQuiescent",
             "quiescence gate blocked reclaim of slot 0 (readers=1, has_ref=False)", usage(4, 32, 16)),
            ("ElasticSameHolderDrained", None, "", usage(4, 16, 0)),
        ])
    return [{
        "name": name, "module_name": "BoundedPoolTrace_" + name, "accepted": True,
        "expected_accepted": code is None, "observed_accepted": code is None,
        "refusal_reason": code, "errors": [f"{name}: {reason}"] if code is not None else [],
        "unchanged_inputs": True, "rocq_verified": True, "owned_bytes": [7, 8, 9],
        "memory": {"peak_bytes": usage(6, 32, 16), "final_bytes": final, "owned_capacity_bytes": 3,
                   "pool_backing_bytes": 32, "metadata_bytes": 176, "reservation_bytes": 211, "budget_bytes": 211},
    } for name, code, reason, final in cases]


def _projection() -> None:
    full, blocked, drained, reused, stale = holdfast_pool.specs(revision=_OLD)
    steps = stale["steps"]
    ensure(full["steps"][:-1] == steps[:6] and blocked["steps"][:-1] == steps[:7]
           and drained["steps"] == steps[:9] and reused["steps"] == steps[:11], "different history prefixes")
    ensure([op["kind"] for op in steps] == [
        "alloc", "borrow_reader", "borrow_reader", "copy_to_owned", "release", "alloc",
        "end_reader", "end_reader", "reclaim", "alloc", "read", "release",
    ] and steps[-2]["handle"] == [0, 0, 1] and steps[-1]["handle"] == [0, 0, 0], "reuse or stale handle")
    summary = holdfast_pool.verify(_reports(), revision=_OLD)
    ensure(summary["proof_replayed"] is summary["production_admission"] is False, "model evidence scope")


def _close_authority() -> None:
    pool = elastic_pool.fixture()
    readers = holdfast_pool._Readers(pool)
    grant = pool.allocate(1, 0, 0)
    first = readers.borrow(grant, "alice")
    second = readers.borrow(grant, "alice")
    other = holdfast_pool._Readers(pool).borrow(grant, "alice")
    readers.close("alice", first)
    pool.release(grant)
    for name, loan in (("alice", first), ("bob", second), ("alice", other),
                       ("alice", holdfast_pool._Loan("alice", grant))):
        try:
            readers.close(name, loan)
        except elastic_pool.PoolError:
            ensure(readers.active == {second}, "refusal consumed an unrelated loan")
        else:
            raise AssertionError("accepted duplicate, wrong-holder or foreign reader")
    readers.close("alice", second)
    readers.drain(grant)
    ensure(not readers.active and pool.slots[grant.slot].phase == "free", "last reader did not drain")


def _reused_reader() -> None:
    histories = {s["name"]: s["steps"] for s in holdfast_pool.specs(revision=_CURRENT)}
    stale = histories["ElasticStaleClose"]
    write = histories["ElasticReaderBlocksWrite"]
    drain = histories["ElasticSecondDrain"]
    ensure(stale[:-1] == write[:-1] == drain[:-4] and stale[-2]["kind"] == "borrow_reader"
           and stale[-2]["handle"] == write[-1]["handle"] == [0, 0, 1]
           and stale[-1]["kind"] == "end_reader" and stale[-1]["handle"] == [0, 0, 0],
           "stale close must target the retired grant with a new reader present")
    ensure([op["kind"] for op in drain[-4:]] == ["end_reader", "write", "release", "reclaim"],
           "second lifetime did not close before writing")
    holdfast_pool.verify(_reports(extended=True), revision=_CURRENT)


def _same_holder() -> None:
    revision = holdfast_handoff_census.VERDICT_REVISION
    prior = holdfast_pool.specs(revision=holdfast_handoff_census.SCHEDULE_REVISION)
    *continued, write, reclaim, drained = holdfast_pool.specs(revision=revision)
    ensure(continued == prior, "previous reader histories changed")
    prefix = prior[-1]["steps"]
    shared = [
        *prefix,
        {"kind": "alloc", "data": [14]},
        {"kind": "borrow_reader", "label": "alice_first", "handle": [0, 0, 2]},
        {"kind": "borrow_reader", "label": "alice_second", "handle": [0, 0, 2]},
        {"kind": "end_reader", "label": "alice_first_close", "handle": [0, 0, 2]},
    ]
    released = [*shared, {"kind": "release", "handle": [0, 0, 2]}]
    ensure(write["steps"] == [*shared, {"kind": "write", "handle": [0, 0, 2], "data": [15],
                                         "label": "ElasticSameHolderWrite"}], "write before final close")
    ensure(reclaim["steps"] == [*released, {"kind": "reclaim", "slot_idx": 0, "label": "ElasticSameHolderReclaim"}],
           "reclaim before final close")
    ensure(drained["steps"] == [*released, {"kind": "end_reader", "label": "alice_second_close", "handle": [0, 0, 2]},
                                {"kind": "reclaim", "slot_idx": 0}], "final reader did not survive quarantine")
    reports = _reports(extended=True, same_holder=True)
    holdfast_pool.verify(reports, revision=revision)
    for altered in (reports[:-3], [*reports[:-2], reports[-1], reports[-2]]):
        try:
            holdfast_pool.verify(altered, revision=revision)
        except ValueError:
            continue
        raise AssertionError("accepted missing or reordered same-holder results")


def _corruptions() -> None:
    original = _reports(extended=True)

    def refuse(reports: list[dict[str, Any]], label: str) -> None:
        try:
            holdfast_pool.verify(reports, revision=_CURRENT)
        except ValueError:
            return
        raise AssertionError(f"accepted corrupt pool report at {label}")

    refuse(_reports(), "historical reports")
    refuse(original[:-1], "missing second drain")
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
            Case("holdfast-elastic-pool-authority", _close_authority),
            Case("holdfast-elastic-pool-reused-reader", _reused_reader),
            Case("holdfast-elastic-pool-same-holder", _same_holder),
            Case("holdfast-elastic-pool-corruptions", _corruptions)]
