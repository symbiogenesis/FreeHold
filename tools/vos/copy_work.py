# SPDX-License-Identifier: Apache-2.0
"""Attribute [measured copy work](../../docs/implementation/contracts/roster-measurement.md#retired-work-within-each-visit)
during the ring reader's existing instruction pass.
"""

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from vos import copy_activation, dialect, tal_copy_checker, tal_copy_cost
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
        submitted: deque[Call] = deque()
        totals: Counter[str] = Counter()
        counts: Counter[str] = Counter()
        largest: Counter[str] = Counter()

        def take(name: str, left: int, right: int) -> Call:
            routine = "vos_copy_" + name
            if not calls or calls[0].routine != routine:
                raise ValueError(f"missing or misplaced {routine} call")
            call = calls.popleft()
            if not left < call.begin < call.end <= right:
                raise ValueError(f"{routine} outside charged window")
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
                    submitted.append(take("submit", last, start))
                    notify = take("notify", last, start)
                    if j == 0 and not notify.begin <= burst["send_order"] < notify.end:
                        raise ValueError("send outside notification call")
                if "refused_snapshot_order" in burst:
                    refused = take("submit", last, start)
                    if not refused.begin <= burst["refused_snapshot_order"] < refused.end:
                        raise ValueError("full queue snapshot outside refused call")
            service = 0
            for j in range(max(1, visit.count)):
                call = take("take", start, stop)
                service += call.end - call.begin
                if visit.count:
                    if not deliveries or not submitted:
                        raise ValueError("missing delivery or submission")
                    request, submit = deliveries.popleft(), submitted.popleft()
                    publication = charge["requests"][j]["publication_order"]
                    if (request["publication_order"] != publication or request["service_order"] != call.begin
                            or not submit.begin <= publication < submit.end
                            or not call.begin <= request["tail_order"] < call.end):
                        raise ValueError("charged request does not match its copy calls")
            windows.append({"begin_order": start, "end_order": stop, "service_instructions": service,
                            "caller_instructions": stop - start - service, "requests": visit.count})
            last = stop
        if calls or bursts or deliveries or submitted or totals.total() != self.attributed:
            raise ValueError("incomplete copy call accounting")
        entries = {name: {"calls": counts[name], "instructions": totals[name],
                          "maximum": largest[name], "conditional_bound": self.bounds[pc].instructions}
                   for pc, name in self.public.items()}
        return {"body_sha256": self.code, "public_calls": counts.total(), "nested_calls": self.nested,
                "service_instructions": self.attributed, "entries": entries, "visits": windows,
                "loops": {name: {"limit": n, "observed_peak": self.peaks[name]}
                          for name, n in self.limits.values()}}
