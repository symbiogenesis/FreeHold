# SPDX-License-Identifier: Apache-2.0
"""Offline reference for [paired reply slots](../../docs/implementation/contracts/service-authoring.md#completion-capacity-at-saturation).

One physical reply slot per request slot, reclaimed in publication order.
The unbounded publication number distinguishes observations across wraps.
It supplies no wire field, runtime credit or production admission evidence.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from vos.ring import Operation, World


@dataclass(frozen=True)
class Publication:
    generation: int
    number: int
    request_id: int


@dataclass(frozen=True)
class Result:
    publication: Publication
    status: str
    committed: bool


@dataclass
class _Slot:
    publication: Publication
    operation: Operation
    malformed: bool
    phase: Literal["submitted", "accepted", "cleanup", "terminal"] = "submitted"
    point: int = 0
    committed: bool = False
    reply: str | None = None


class CompletionWindow:
    """Check one session's observed submission, service and client events."""

    def __init__(self, world: World, *, start: int = 0) -> None:
        ring = world["ring"]
        self.capacity = ring["capacity"]
        self.span = ring["index_span"]
        self.generation = ring["session_generation"]
        self.generation_bits = 8 * world["encoding"]["generation_bytes"]
        self.id_bits = 8 * world["encoding"]["request_id_bytes"]
        self.max_accepted = ring["max_accepted"]
        self.operations = {op["name"]: op for op in world["operations"]}
        if (not 0 < self.max_accepted <= self.capacity <= ring["completion_capacity"]
                or self.span < 2 * self.capacity or self.span % self.capacity
                or type(start) is not int or not 0 <= start < self.span
                or self.generation < 0 or self.generation.bit_length() > self.generation_bits
                or len(self.operations) != len(world["operations"]) or not self.operations):
            raise ValueError("invalid paired-slot composition")
        for op in self.operations.values():
            policy = op["cancellation"]
            if policy is not None and not 0 < policy["commit_index"] <= policy["points"]:
                raise ValueError("invalid cancellation policy for paired slots")
        self._head = self._tail = start
        self._slots: dict[int, _Slot] = {}

    @property
    def indices(self) -> tuple[int, int]:
        return self._head % self.span, self._tail % self.span

    @property
    def obligations(self) -> tuple[int, int]:
        """Return outstanding operations (including refusals) and unread replies."""
        unread = sum(slot.reply is not None for slot in self._slots.values())
        return len(self._slots) - unread, unread

    def _lookup(self, publication: Publication) -> _Slot:
        slot = self._slots.get(publication.number % self.capacity)
        if slot is None or slot.publication != publication:
            raise ValueError("stale or unobserved publication")
        return slot

    def publish(self, slot: int | None, request_id: int, operation: str, *,
                malformed: bool = False) -> Publication | None:
        """A reported would_block has no slot. Even malformed offers need backing."""
        expected = self._head % self.capacity
        if self._head - self._tail == self.capacity:
            if slot is not None:
                raise ValueError("overwrite of outstanding reply obligation")
            return None
        if type(slot) is not int or slot != expected or slot in self._slots:
            raise ValueError("wrong submission slot")
        if type(request_id) is not int or request_id < 0 or request_id.bit_length() > self.id_bits:
            raise ValueError("unrepresentable request ID")
        if operation not in self.operations or type(malformed) is not bool:
            raise ValueError("unknown operation or validation outcome")
        duplicate = any(s.publication.request_id == request_id and s.reply is None
                        and not s.malformed for s in self._slots.values())
        key = Publication(self.generation, self._head, request_id)
        self._slots[slot] = _Slot(key, self.operations[operation], malformed or duplicate)
        self._head += 1
        return key

    def accept(self, publication: Publication) -> None:
        slot = self._lookup(publication)
        if slot.malformed or slot.phase != "submitted":
            raise ValueError("invalid acceptance")
        if sum(s.phase in ("accepted", "cleanup") for s in self._slots.values()) >= self.max_accepted:
            raise ValueError("accepted work exceeds reservation")
        slot.phase = "accepted"

    def advance(self, publication: Publication, point: int) -> None:
        slot = self._lookup(publication)
        policy = slot.operation["cancellation"]
        if (slot.phase != "accepted" or policy is None or type(point) is not int
                or not slot.point < point <= policy["points"]):
            raise ValueError("invalid cancellation point")
        slot.point = point
        slot.committed = point >= policy["commit_index"]

    def cancel(self, generation: int, request_id: int) -> str:
        """A control answer creates no additional data-plane obligation."""
        if type(generation) is not int or type(request_id) is not int:
            raise ValueError("invalid cancellation identity")
        if generation == self.generation:
            for slot in self._slots.values():
                if (slot.publication.request_id == request_id and not slot.malformed
                        and slot.phase in ("submitted", "accepted")
                        and slot.operation["cancellation"] is not None):
                    if slot.committed:
                        return "too_late"
                    slot.phase = "cleanup"
                    return "cancelled"
        return "not_live"

    def terminal(self, publication: Publication, slot_index: int, status: str, *,
                 holders: int = 0, payload_changed: bool = False) -> None:
        """Observe a refusal, completed cleanup or normal success in this trial."""
        slot = self._lookup(publication)
        if (type(slot_index) is not int or slot_index != publication.number % self.capacity
                or slot.reply is not None or type(holders) is not int or holders != 0):
            raise ValueError("misplaced, duplicate or held reply")
        if slot.malformed:
            valid = slot.phase == "submitted" and status in ("invalid", "refused")
        elif slot.phase == "cleanup":
            valid = status == "cancelled"
        else:
            valid = (slot.phase == "accepted" and status == "ok"
                     and (slot.committed or slot.operation["cancellation"] is None))
        if not valid or (status != "ok" and payload_changed):
            raise ValueError("invalid terminal transition or payload effect")
        slot.phase, slot.reply = "terminal", status

    def consume(self, slot_index: int) -> Result:
        slot = self._slots.get(slot_index)
        if (type(slot_index) is not int or slot_index != self._tail % self.capacity
                or slot is None or slot.reply is None):
            raise ValueError("out-of-order or premature reclamation")
        del self._slots[slot_index]
        self._tail += 1
        return Result(slot.publication, slot.reply, slot.committed)

    def restart(self, *, revoked: bool, quiesced: bool, elapsed: int) -> list[Result]:
        """Close all logical outcomes before any slot or ID is reused."""
        if (revoked is not True or quiesced is not True
                or (self.generation + 1).bit_length() > self.generation_bits
                or type(elapsed) is not int or elapsed < 0):
            raise ValueError("unsafe restart")
        outcomes: list[Result] = []
        for slot in self._slots.values():
            policy = slot.operation["cancellation"]
            if (slot.phase in ("accepted", "cleanup") and policy is not None
                    and elapsed > policy["quiescence_bound"]):
                raise ValueError("quiescence deadline missed")
            outcomes.append(Result(slot.publication, slot.reply or "peer_restarted", slot.committed))
        self._slots.clear()
        self._head = self._tail = 0
        self.generation += 1
        return outcomes
