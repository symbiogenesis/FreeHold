# SPDX-License-Identifier: Apache-2.0
"""Attribute [measured copy work](../../docs/implementation/contracts/roster-measurement.md#retired-work-within-each-visit)
during the ring reader's existing instruction pass.
"""

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from vos import copy_activation, dialect, ring_measurement, tal_copy_checker, tal_copy_cost
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from vos.copy_measurement import Visit
    from vos.copy_replay import _Product


@dataclass
class _Frame:
    entry: int
    begin: int
    resume: int
    counts: Counter[int] = field(default_factory=Counter)


@dataclass(frozen=True)
class Call:
    routine: str
    begin: int
    end: int  # exclusive, after executing the return


@dataclass(frozen=True)
class _Offer:
    submit: Call
    arm: int
    instructions: Counter[str]
    ticks: Counter[str]


class _Ledger:
    """Compute [overlapping waits](../../docs/implementation/contracts/roster-measurement.md#response-accounting-across-overlapping-requests)
    by subtracting two snapshots of a single count of retired work.
    """

    def __init__(self, divisor: int) -> None:
        self.divisor = divisor
        self.position = 0
        self.client = -1
        self.instructions: Counter[str] = Counter()
        self.ticks: Counter[str] = Counter()
        self.requests: list[dict[str, Any]] = []

    def _advance(self, role: str, end: int) -> None:
        if end < self.position:
            raise ValueError("overlapping measured copy calls")
        self.instructions[role] += end - self.position
        self.ticks[role] += end // self.divisor - self.position // self.divisor
        self.position = end

    def call(self, role: str, call: Call) -> None:
        if self.client >= call.begin:
            raise ValueError("caller observation overlaps the next copy call")
        self._advance("caller", call.begin)
        self._advance(role, call.end)

    def offer(self, call: Call, arm: int) -> _Offer:
        return _Offer(call, arm, self.instructions.copy(), self.ticks.copy())

    def response(self, offer: _Offer, take: Call, visit: int, stop: int,
                 row: dict[str, int], charge: dict[str, int]) -> None:
        publication, tail, client = row["publication_order"], row["tail_order"], row["client_order"]
        if (offer.arm != row["arm_order"]
                or not offer.submit.begin <= publication < row["exchange_order"] < offer.submit.end
                or not take.begin <= tail < take.end <= client < stop):
            raise ValueError("wrong copy burst, exchange or client observation")
        self.client = client

        def split(current: Counter[str], previous: Counter[str], unit: int) -> dict[str, int]:
            # The earlier snapshot includes the whole submit. The current one
            # includes this take. Put only their overlap with the wait into it.
            wait = current - previous
            wait["submit"] += offer.submit.end // unit - publication // unit
            wait["take"] -= take.end // unit - take.begin // unit
            if (min(wait.values()) < 0 or wait.total() != take.begin // unit - publication // unit):
                raise ValueError("copy response wait does not cover the measured interval")
            return {**{f"wait_{role}": amount for role, amount in wait.items() if amount},
                    "to_tail": tail // unit - take.begin // unit,
                    "return": take.end // unit - tail // unit,
                    "observation": client // unit - take.end // unit}

        instructions = split(self.instructions, offer.instructions, 1)
        ticks = split(self.ticks, offer.ticks, self.divisor)
        if (row["wait_ticks"] != take.begin // self.divisor - publication // self.divisor
                or row["tail_ticks"] != row["wait_ticks"] + ticks["to_tail"]
                or row["client_ticks"] != sum(ticks.values())):
            raise ValueError("copy response durations disagree with charged work")
        self.requests.append({"publication_order": publication, "visit": visit, "instructions": instructions,
                              "ticks": ticks, "declaration_units": sum(charge[k] for k in ring_measurement.COST_FIELDS)})

    def finish(self, end: int, overhead: int) -> dict[str, Any]:
        self._advance("caller", end)
        if self.instructions.total() != end or self.ticks.total() != end // self.divisor:
            raise ValueError("incomplete copy work partition")
        return {"end_order_exclusive": end, "instructions": dict(self.instructions), "ticks": dict(self.ticks),
                "overhead_declaration_units": overhead, "requests": self.requests}


class Observer:
    """Follow a direct-call stack on the uninterrupted standalone workload."""

    def __init__(self, product: _Product, base: int, begin: int, end: int) -> None:
        entries = {name: base + offset for name, offset in product.offsets.items()}
        proof = tal_copy_checker.produce(product.body, base, entries)
        limits = tal_copy_cost.premises(product.config)
        visits = tuple(limits.values())
        plan = tal_copy_cost.propose(proof, visits)
        checked = tal_copy_cost.check(product.body, base, entries, proof, plan, visits,
                                      copy_activation.STACK_BYTES)
        self.bounds = checked.bounds
        self.words = checked.code
        self.limits = {loop.header: (name, checked.header_visits[loop.header])
                       for loop, name in zip(plan.loops, limits, strict=True)}
        self.code = digest_bytes(product.body)
        self.lo, self.hi = base, base + len(copy_activation.padded(product.body, base))
        self.ends = {b.end - 4: b for b in proof.blocks}
        self.public = {pc: name for name, pc in entries.items()}
        self.call_word = dialect.encode("cjalr", [1, 5, 0], 0)
        self.begin, self.end = begin, end
        self.clocks: list[tuple[int, int]] = []
        self.calls: list[Call] = []
        self.stack: list[_Frame] = []
        self.previous: tuple[int, int] | None = None
        self.expected: tuple[int, ...] = ()
        self.nested = 0
        self.peaks: Counter[str] = Counter()
        self.attributed = 0

    def record(self, order: int, pc: int, raw: int) -> None:
        """The ring reader already checked order, PC alignment and the loaded word."""
        if self.expected and pc not in self.expected:
            raise ValueError(f"wrong copy continuation at instruction {order}")
        if not self.lo <= pc < self.hi:
            if self.stack:
                raise ValueError("service left its executable before returning")
            self.expected = ()
            self.previous = pc, raw
            if pc in (self.begin, self.end):
                self.clocks.append((pc, order))
            return
        if not self.stack:
            if pc not in self.public or self.previous is None or self.previous[1] != self.call_word:
                raise ValueError("unexpected external copy entry")
            self.stack.append(_Frame(pc, order, self.previous[0] + 4))
            self.previous = None
        self.attributed += 1
        frame = self.stack[-1]
        if pc in self.limits:
            name, limit = self.limits[pc]
            frame.counts[pc] += 1
            if frame.counts[pc] > limit:
                raise ValueError(f"{name} exceeded its header visit limit")
            self.peaks[name] = max(self.peaks[name], frame.counts[pc])
        block = self.ends.get(pc)
        if block is None:
            self.expected = (pc + 4,)
        elif block.kind == "call":
            target, resume = block.targets
            self.stack.append(_Frame(target, order + 1, resume))
            self.nested += 1
            self.expected = (target,)
        elif block.kind == "return":
            if order + 1 - frame.begin > self.bounds[frame.entry].instructions:
                raise ValueError(f"{frame.entry:#x}: observed invocation exceeds instruction bound")
            self.stack.pop()
            self.expected = (frame.resume,)
            if not self.stack:
                self.calls.append(Call(self.public[frame.entry], frame.begin, order + 1))
        else:
            self.expected = block.targets

    def finish(self, visits: list[Visit], observed: dict[str, Any], divisor: int) -> dict[str, Any]:
        """Join each timed call to its charge and, on delivery, to its exact publication."""
        if not visits or self.stack or self.expected or len(self.clocks) != 2 * len(visits):
            raise ValueError("missing return or visit clocks")
        calls = deque(self.calls)
        deliveries = deque(observed["response"]["deliveries"])
        bursts = deque(observed["response"]["bursts"])
        submitted: deque[_Offer] = deque()
        ledger = _Ledger(divisor)
        totals: Counter[str] = Counter()
        counts: Counter[str] = Counter()
        largest: Counter[str] = Counter()

        def take(name: str, left: int, right: int, role: str | None = None) -> Call:
            routine = "vos_copy_" + name
            if not calls or calls[0].routine != routine:
                raise ValueError(f"missing or misplaced {routine} call")
            call = calls.popleft()
            if not left < call.begin < call.end <= right:
                raise ValueError(f"{routine} outside charged window")
            ledger.call(role or name, call)
            counts[routine] += 1
            totals[routine] += call.end - call.begin
            largest[routine] = max(largest[routine], call.end - call.begin)
            return call

        last = take("init_generation", -1, self.clocks[0][1]).end
        windows = []
        for i, (visit, row, charge) in enumerate(zip(visits, observed["visits"], observed["charges"], strict=True)):
            (start_pc, start), (stop_pc, stop) = self.clocks[2 * i:2 * i + 2]
            if ((start_pc, stop_pc) != (self.begin, self.end) or not last < start < stop
                    or (row["begin_tick"], row["end_tick"]) != (start // divisor, stop // divisor)
                    or charge["trace_order"] != stop or len(charge["requests"]) != visit.count):
                raise ValueError("copy charge window differs from clock pair")
            if visit.offered and not visit.offset:
                if not bursts or submitted:
                    raise ValueError("missing or overlapping copy burst")
                burst = bursts.popleft()
                if burst["offered"] != visit.offered or burst["policy"] != visit.policy:
                    raise ValueError("copy burst differs from scheduled workload")
                arm = take("prepare_sleep", last, start)
                if not arm.begin <= burst["arm_order"] < burst["recheck_order"] < arm.end:
                    raise ValueError("arm outside preparation call")
                for j in range(visit.offered):
                    submit = take("submit", last, start)
                    submitted.append(ledger.offer(submit, burst["arm_order"]))
                    notify = take("notify", last, start)
                    if j == 0 and not notify.begin <= burst["send_order"] < notify.end:
                        raise ValueError("send outside notification call")
                if "refused_snapshot_order" in burst:
                    refused = take("submit", last, start, "refused_submit")
                    if not refused.begin <= burst["refused_snapshot_order"] < refused.end:
                        raise ValueError("full queue snapshot outside refused call")
            service = 0
            for j in range(max(1, visit.count)):
                call = take("take", start, stop, "take" if visit.count else "empty_take")
                service += call.end - call.begin
                if visit.count:
                    if not deliveries or not submitted:
                        raise ValueError("missing delivery or submission")
                    request, offer = deliveries.popleft(), submitted.popleft()
                    publication = charge["requests"][j]["publication_order"]
                    if request["publication_order"] != publication or request["service_order"] != call.begin:
                        raise ValueError("charged request does not match its copy calls")
                    ledger.response(offer, call, i, stop, request, charge["requests"][j])
            windows.append({"begin_order": start, "end_order": stop, "service_instructions": service,
                            "caller_instructions": stop - start - service, "requests": visit.count})
            last = stop
        if calls or bursts or deliveries or submitted or totals.total() != self.attributed:
            raise ValueError("incomplete copy call accounting")
        entries = {name: {"calls": counts[name], "instructions": totals[name],
                          "maximum": largest[name], "conditional_bound": self.bounds[pc].instructions}
                   for pc, name in self.public.items()}
        overhead = sum(row["activation_overhead_cost"] for row in observed["charges"])
        return {"body_sha256": self.code, "public_calls": counts.total(), "nested_calls": self.nested,
                "service_instructions": self.attributed, "entries": entries, "visits": windows,
                "accounting": ledger.finish(self.clocks[-1][1] + 2, overhead),
                "loops": {name: {"limit": n, "observed_peak": self.peaks[name]}
                          for name, n in self.limits.values()}}
