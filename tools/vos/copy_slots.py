# SPDX-License-Identifier: Apache-2.0
"""Check the [measured slot history](../../docs/implementation/contracts/roster-measurement.md#independent-holder-and-slot-coverage)
against the ordered effects of the two timed scalar workloads.
"""

from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from vos import copy_sweep, copy_target

if TYPE_CHECKING:
    from vos import copy_service, copy_work, ring_trace

type Effect = tuple[str, int, int, int]


@dataclass(frozen=True)
class _Live:
    publication: int
    request: int
    base: int
    staged: int


class Observer:
    """Collect slot traffic alongside the header reader and join it to actual call intervals."""

    def __init__(self, config: copy_service.Config, layout: ring_trace.CopyRingLayout,
                 sites: dict[str, int]) -> None:
        self.config = config
        self.ring = layout.ring_base
        # [Target layout](../../components/copy-service/src/target_layout.c)
        # and [payload fields](../../components/copy-service/include/vos_copy_service.h).
        self.stride = 24 + config.maximum
        self.limit = self.ring + copy_target.RING_BYTES
        if self.stride % 8 or 16 + config.capacity * self.stride > copy_target.RING_BYTES:
            raise ValueError("unsupported measured slot geometry")
        self.delivered = sites["delivered"]
        self.length = layout.length_output
        self.request = layout.request_output
        self.source = sites["balance"] + 8
        self.source_end = self.source + 8 * config.capacity
        self.retire = sites["retire_clock"]
        self.retiring = False
        self.events: deque[tuple[int, Effect]] = deque()

    def record(self, order: int, pc: int, kind: str, fields: tuple[int, ...]) -> None:
        if kind not in ("R", "W"):
            return
        if pc == self.retire:
            self.retiring = True
        address, width, tag, value = fields
        end = address + width
        # Header indices and the arm word have their own observer. Include
        # the generation, all slot padding and the unused end of the grant.
        if ((address < self.limit and self.ring + 8 < end)
                or (address < self.source_end and self.source < end)
                or (not self.retiring and address < copy_sweep.GRANT + 8 and end > copy_sweep.GRANT)
                or (kind == "W" and address in (self.delivered, self.length, self.request))):
            if tag:
                raise ValueError("tagged copy slot or payload traffic")
            self.events.append((order, (kind, address, width, value)))

    def _slot(self, index: int) -> int:
        return self.ring + 16 + self.stride * (index % self.config.capacity)

    def _initial(self) -> list[Effect]:
        return [("W", self.ring + 8, 4, self.config.generation),
                *(("W", self._slot(i) + offset, width, 0)
                  for i in range(self.config.capacity)
                  for offset, width in ((0, 4), (4, 4), (8, 4), (12, 4), (16, 8)))]

    def _offer(self, base: int, request: int, live: deque[_Live], reused: bool) -> list[Effect]:
        """The [producer](../../components/copy-service/src/copy_service.c) scans only live identifiers."""
        effects: list[Effect] = [("R", self.ring + 8, 4, self.config.generation)]
        if len(live) == self.config.capacity:
            return effects
        if any(item.request == request or item.base == base for item in live):
            raise ValueError("duplicate live request or occupied copy slot")
        source = copy_sweep.GRANT if request == 1 else self.source + (request - 2) * 8
        effects.extend(("R", item.base + 12, 4, item.request) for item in live)
        # A reclaimed slot must pass both sides of the short-circuit state test.
        effects.extend([("R", base, 4, 5)] * 2 if reused else [("R", base, 4, 0)])
        effects.extend([
            ("R", base + 4, 4, 0), ("W", base, 4, 0), ("W", base + 12, 4, request),
            ("W", base + 8, 4, 0), ("R", base, 4, 0), ("W", base, 4, 1),
            ("R", source, 1, request), ("W", base + 24, 1, request),
            ("W", base + 16, 8, 1), ("W", base + 8, 4, 1), ("R", base, 4, 1), ("W", base, 4, 2),
        ])
        return effects

    def _take(self, entry: _Live) -> list[Effect]:
        """Require the single reader from acceptance to the last client output store."""
        base, request = entry.base, entry.request
        length = ("R", base + 16, 8, 1)
        return [
            ("R", base, 4, 2), ("R", base + 8, 4, 1), ("R", base + 4, 4, 0), length,
            ("R", base, 4, 2), ("R", base + 8, 4, 1), ("W", base, 4, 3), ("W", base + 4, 4, 1),
            length, length, ("R", base + 24, 1, request), ("W", self.delivered, 1, request),
            length, ("W", self.length, 8, 1), ("R", base + 12, 4, request),
            ("W", self.request, 4, request), ("W", base + 4, 4, 0),
            ("R", base, 4, 3), ("W", base, 4, 4), ("R", base, 4, 4),
            ("R", base + 4, 4, 0), ("W", base, 4, 5),
        ]

    def _match(self, call: copy_work.Call, stop: int, expected: list[Effect]) -> int:
        last = call.begin - 1
        for effect in expected:
            if not self.events:
                raise ValueError(f"missing measured slot effect in {call.routine}")
            order, actual = self.events.popleft()
            if not last < order < stop or actual != effect:
                raise ValueError(f"measured slot effect differs in {call.routine} at {order}: {actual} != {effect}")
            last = order
        if self.events and self.events[0][0] < call.end:
            raise ValueError(f"extra measured slot effects in {call.routine}")
        return last

    def finish(self, calls: list[copy_work.Call], deliveries: list[dict[str, int]]) -> dict[str, Any]:
        """Use the validated call stack and charge-matched deliveries to delimit each operation."""
        if not calls or calls[0].routine != "vos_copy_init_generation":
            raise ValueError("missing measured slot initialization")
        live: deque[_Live] = deque()
        submitted = deque(deliveries)
        completed = deque(deliveries)
        head = scans = refusals = 0
        rows = []
        used: set[int] = set()
        self._match(calls[0], calls[0].end, self._initial())
        for call in calls[1:]:
            if call.routine == "vos_copy_submit":
                base = self._slot(head)
                if len(live) == self.config.capacity:
                    self._match(call, call.end, self._offer(base, 0, live, True))
                    refusals += 1
                    continue
                if not submitted:
                    raise ValueError("uncharged copy slot submission")
                row = submitted.popleft()
                publication, request = row["publication_order"], row["request"]
                if not call.begin < publication < call.end or row["payload_bytes"] != 1:
                    raise ValueError("wrong slot publication or width")
                scans += len(live)
                staged = self._match(call, publication, self._offer(base, request, live, base in used))
                live.append(_Live(publication, request, base, staged))
                used.add(base)
                head = (head + 1) % self.config.span
            elif call.routine == "vos_copy_take" and live:
                entry = live.popleft()
                row = completed.popleft()
                tail = row["tail_order"]
                if row["publication_order"] != entry.publication or not call.begin < tail < call.end:
                    raise ValueError("copy slot completion differs from the charged request")
                reclaimed = self._match(call, tail, self._take(entry))
                rows.append({"slot": (entry.base - self.ring - 16) // self.stride,
                             "submitted_order": entry.staged, "publication_order": entry.publication,
                             "reclaimed_order": reclaimed, "tail_order": tail})
            else:
                self._match(call, call.end, [])
        if live or self.events or submitted or completed:
            raise ValueError("incomplete measured copy slot coverage")
        return {"initialized": self.config.capacity, "used": len(used), "reuses": len(rows) - len(used),
                "live_id_reads": scans, "full_refusals": refusals, "deliveries": rows}
