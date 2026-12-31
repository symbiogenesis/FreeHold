# SPDX-License-Identifier: Apache-2.0
"""Project [elastic pool](elastic_pool.py#Pool) histories onto HoldFast's bounded pool.

Reader identities and retained copies belong to this client. FreeHold clears
its register holder only after the last reader closes. HoldFast sees a single
reclaim for the completed barrier and sweep. Its metadata budget describes
the model, leaving target layout, authority and stack measurements open.
"""

from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

from vos import elastic_pool, holdfast_handoff_census, revocation

type Record = dict[str, Any]


@dataclass(frozen=True, eq=False)
class _Loan:
    """A distinct local receipt even for two borrows by the same holder."""

    holder: str
    grant: elastic_pool.Grant


@dataclass
class _Readers:
    pool: elastic_pool.Pool
    active: set[_Loan] = field(default_factory=set)

    def borrow(self, grant: elastic_pool.Grant, holder: str) -> _Loan:
        self.pool.live(grant)
        loan = _Loan(holder, grant)
        self.active.add(loan)
        return loan

    def close(self, holder: str, loan: _Loan) -> None:
        if loan not in self.active or loan.holder != holder:
            raise elastic_pool.PoolError("no matching reader")
        self.pool.check_parent()
        slot = self.pool.slots[loan.grant.slot]
        if slot.grant != loan.grant or slot.phase not in ("live", "pending"):
            raise elastic_pool.PoolError("retired reader")
        self.active.remove(loan)

    def count(self, grant: elastic_pool.Grant) -> int:
        return sum(loan.grant == grant for loan in self.active)

    def write(self, grant: elastic_pool.Grant, byte: int) -> None:
        if self.count(grant):
            raise elastic_pool.PoolError("live reader")
        self.pool.write(grant, 0, byte)

    def drain(self, grant: elastic_pool.Grant) -> None:
        if self.count(grant):
            raise elastic_pool.PoolError("live reader")
        if self.pool.slots[grant.slot].grant != grant:
            raise elastic_pool.PoolError("stale or foreign grant")
        self.pool.clear_registers(grant.slot)
        self.pool.barrier()
        self.pool.sweep_begin()
        self.pool.sweep_end()


def _trials(revision: str) -> list[tuple[Record, Record]]:
    pool = elastic_pool.Pool(elastic_pool.Plan(
        0, 0, 64, 32, (elastic_pool.SizeClass(16, 16),), ((64, 0), (80, 0)), 32,
    ))
    capacity = len(pool.slots)
    width = pool.plan.classes[0].length
    metadata = 32 + (40 + 32) * capacity
    initial = [7, 8, 9]
    budget = pool.plan.span + metadata + len(initial)
    lengths: dict[int, int] = {}
    readers = _Readers(pool)
    extended = holdfast_handoff_census.requires_packet_sentry(revision)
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
        loans = readers.active.copy()
        try:
            call()
        except (elastic_pool.PoolError, revocation.RevocationError) as error:
            if str(error) == reason and pool == before and loans == readers.active:
                return
        raise ValueError(f"expected unchanged elastic pool on {reason}")

    old = allocate(1, initial)
    handle = [0, old.slot, 0]
    alice = readers.borrow(old, "alice")
    step("borrow_reader", label=alice.holder, handle=handle)
    bob = readers.borrow(old, "bob")
    step("borrow_reader", label=bob.holder, handle=handle)
    owned = [pool.memory[old.base + i] for i in range(len(initial))]
    step("copy_to_owned", handle=handle)
    pool.release(old)
    step("release", handle=handle)
    allocate(2, [11])
    refuse(lambda: pool.allocate(3, 0, 0), "chunk class exhausted")
    record("ElasticQuarantineFull", "ErrCapacityExhausted", "pool capacity exhausted", kind="alloc", data=[12])

    if extended:
        refuse(lambda: readers.borrow(old, "late"), "stale or foreign grant")
        record("ElasticRetiredBorrow", "ErrInvalidSlot", f"slot {old.slot} is not live (quarantined)",
               kind="borrow_reader", handle=handle)
    readers.close("bob", bob)
    step("end_reader", label="bob_close", handle=handle)
    # A count-only close here would consume Alice's loan. These attempts
    # stop in the host client and never become HoldFast operations.
    refuse(lambda: readers.close("bob", bob), "no matching reader")
    refuse(lambda: readers.close("bob", alice), "no matching reader")
    refuse(lambda: readers.close("alice", _Loan("alice", old)), "no matching reader")
    refuse(lambda: readers.drain(old), "live reader")
    refuse(pool.barrier, "authority:register")
    record("ElasticReaderBlocks", "ErrNotQuiescent",
           f"quiescence gate blocked reclaim of slot {old.slot} (readers={readers.count(old)}, has_ref=False)",
           kind="reclaim", slot_idx=old.slot)
    readers.close("alice", alice)
    step("end_reader", label="alice_close", handle=handle)
    if extended:
        refuse(lambda: readers.close("alice", alice), "no matching reader")
        record("ElasticDoubleClose", "ErrNoActiveReader", f"slot {old.slot} has zero active readers",
               kind="end_reader", handle=handle)
    readers.drain(old)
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
    if extended:
        current = [0, new.slot, 1]
        again = readers.borrow(new, "alice")
        step("borrow_reader", label="alice_again", handle=current)
        refuse(lambda: readers.close("alice", alice), "no matching reader")
        record("ElasticStaleClose", "ErrStaleGeneration", "stale generation handle gen=0, slot gen=1",
               kind="end_reader", handle=handle)
        refuse(lambda: readers.write(new, 13), "live reader")
        record("ElasticReaderBlocksWrite", "ErrNotQuiescent", f"slot {new.slot} still has readers or references",
               kind="write", handle=current, data=[13])
        readers.close("alice", again)
        step("end_reader", label="alice_again_close", handle=current)
        readers.write(new, 13)
        step("write", handle=current, data=[13])
        pool.release(new)
        step("release", handle=current)
        refuse(lambda: readers.drain(old), "stale or foreign grant")
        readers.drain(new)
        step("reclaim", slot_idx=new.slot)
        if readers.active or owned != initial or pool.memory[new.base] != 13:
            raise ValueError("retained copy, reused backing or reader balance differs")
        record("ElasticSecondDrain")
        if holdfast_handoff_census.requires_packet_verdict(revision):
            third = allocate(4, [14])
            if third.slot != old.slot or third.serial in (old.serial, new.serial):
                raise ValueError("expected a third lifetime in the drained slot")
            current = [0, third.slot, 2]
            first = readers.borrow(third, "alice")
            step("borrow_reader", label="alice_first", handle=current)
            second = readers.borrow(third, "alice")
            step("borrow_reader", label="alice_second", handle=current)
            readers.close("alice", first)
            step("end_reader", label="alice_first_close", handle=current)
            refuse(lambda: readers.close("alice", first), "no matching reader")
            refuse(lambda: readers.close("alice", again), "no matching reader")
            refuse(lambda: readers.write(third, 15), "live reader")
            record("ElasticSameHolderWrite", "ErrNotQuiescent", f"slot {third.slot} still has readers or references",
                   kind="write", handle=current, data=[15])
            pool.release(third)
            step("release", handle=current)
            refuse(lambda: readers.drain(third), "live reader")
            record("ElasticSameHolderReclaim", "ErrNotQuiescent",
                   f"quiescence gate blocked reclaim of slot {third.slot} (readers={readers.count(third)}, has_ref=False)",
                   kind="reclaim", slot_idx=third.slot)
            readers.close("alice", second)
            step("end_reader", label="alice_second_close", handle=current)
            readers.drain(third)
            step("reclaim", slot_idx=third.slot)
            if readers.active or owned != initial or pool.memory[third.base] != 14:
                raise ValueError("last borrow did not release the preserved backing")
            record("ElasticSameHolderDrained")
    return trials


def specs(*, revision: str) -> list[Record]:
    """Generate the exact ordered check-pool inputs from the host reference."""
    return [deepcopy(spec) for spec, _ in _trials(revision)]


def _same(actual: object, expected: object) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict) and isinstance(actual, dict):
        return actual.keys() == expected.keys() and all(_same(actual[k], v) for k, v in expected.items())
    if isinstance(expected, list) and isinstance(actual, list):
        return len(actual) == len(expected) and all(_same(a, b) for a, b in zip(actual, expected, strict=True))
    return actual == expected


def verify(reports: list[Record], *, revision: str) -> Record:
    """Check the CLI's complete reports, including the state before each refusal."""
    expected = [report for _, report in _trials(revision)]
    if type(reports) is not list or len(reports) != len(expected):
        raise ValueError("bounded pool report inventory differs")
    for actual, report in zip(reports, expected, strict=True):
        if not _same(actual, report):
            raise ValueError(f"bounded pool report differs for {report['name']}")
    return {
        "histories": {r["name"]: {"refusal": r["refusal_reason"], "memory": r["memory"]} for r in expected},
        "proof_replayed": False, "production_admission": False,
    }
