# SPDX-License-Identifier: Apache-2.0
"""Finite [patrol across wakes](../../docs/implementation/storage-recovery-policy.md#patrol-across-short-sessions).

Each session gets one visit. Mapping and checkpoint publication are separate
atomic steps. The independent expected checkpoint stands for a verified,
fresh binding. This fixture exercises neither a verifier nor NAND timing.
"""

from dataclasses import dataclass, replace
from itertools import product

COPIES = (b"metadata", b"current", b"retained", b"parity")
CUTS = ("before-read", "read", "rewrite", "mapping", "verified", "checkpoint")


@dataclass(frozen=True)
class Page:
    address: int
    generation: int


@dataclass(frozen=True)
class Checkpoint:
    medium: int
    round_id: int
    cursor: int
    checked: tuple[Page | None, ...]


def recover(mapping: list[Page], saved: Checkpoint | None, expected: Checkpoint) -> Checkpoint:
    """An unchecked slot remains due, including an interrupted repair."""
    if saved is None or saved != expected:
        return Checkpoint(expected.medium, expected.round_id, 0, (None,) * len(mapping))
    checked = tuple(page if page == old else None
                    for page, old in zip(mapping, saved.checked, strict=True))
    return replace(saved, checked=checked)


class Medium:
    """Two physical addresses per copy, with retired space reusable in this model."""

    def __init__(self) -> None:
        self.mapping = [Page(i, 0) for i in range(len(COPIES))]
        self.data = dict(enumerate(COPIES))
        self.weak = {self.mapping[0], self.mapping[-1]}

    def stage(self, source: Page) -> Page:
        if source not in self.mapping:
            raise ValueError("stale repair source")
        destination = Page((source.address + len(COPIES)) % (2 * len(COPIES)),
                           source.generation + 1)
        self.data[destination.address] = self.data[source.address]
        return destination

    def publish(self, slot: int, source: Page, destination: Page) -> None:
        if (self.mapping[slot] != source or destination.generation != source.generation + 1
                or destination.address != (source.address + len(COPIES)) % (2 * len(COPIES))
                or self.data[destination.address] != COPIES[slot]):
            raise ValueError("stale repair or incorrect replacement")
        self.mapping[slot] = destination

    def read(self, slot: int, observed: set[Page]) -> bool:
        page = self.mapping[slot]
        if self.data[page.address] != COPIES[slot]:
            raise AssertionError("mapped copy disagrees with independent contents")
        if page in self.weak:
            return False
        observed.add(page)
        return True


def visit(medium: Medium, progress: Checkpoint, observed: set[Page],
          cut: str | None) -> Checkpoint | None:
    """Power loss discards everything except durable writes and the last publication."""
    count = len(medium.mapping)
    slot = next((progress.cursor + offset) % count for offset in range(count)
                if progress.checked[(progress.cursor + offset) % count] is None)
    if cut == "before-read":
        return None
    healthy = medium.read(slot, observed)
    if cut == "read":
        return None
    if not healthy:
        source = medium.mapping[slot]
        replacement = medium.stage(source)
        if cut == "rewrite":
            return None
        medium.publish(slot, source, replacement)
        if cut == "mapping":
            return None
        if not medium.read(slot, observed):
            raise AssertionError("durable repair failed readback")
    if cut == "verified":
        return None
    checked = list(progress.checked)
    checked[slot] = medium.mapping[slot]
    return replace(progress, cursor=(slot + 1) % count, checked=tuple(checked))


def trial(cut_session: int, cut: str, hot_writes: int) -> int:
    medium = Medium()
    count = len(medium.mapping)
    expected = Checkpoint(1, 1, 0, (None,) * count)
    saved = None
    # One lost visit and at most one extra visit for the hot copy behind the
    # cursor. All hot writes end before the first pass can reach the tail.
    bound = count + 1 + int(hot_writes > 0)
    for session in range(1, bound + 1):
        progress = recover(medium.mapping, saved, expected)
        observed: set[Page] = set()
        candidate = visit(medium, progress, observed, cut if session == cut_session else None)
        if candidate is not None:
            for page, prior, credit in zip(medium.mapping, progress.checked, candidate.checked, strict=True):
                if credit is not None and (credit != page or (credit != prior and page not in observed)):
                    raise AssertionError("checkpoint lacks a fresh read of a newly credited allocation")
            saved = candidate
            expected = replace(candidate)
        if session <= hot_writes:
            source = medium.mapping[0]
            medium.publish(0, source, medium.stage(source))
        reopened = recover(medium.mapping, saved, expected)
        for slot, (page, checked) in enumerate(zip(medium.mapping, reopened.checked, strict=True)):
            if medium.data[page.address] != COPIES[slot]:
                raise AssertionError("lost a live copy across reopen")
            if checked is not None and (checked != page or checked != expected.checked[slot]):
                raise AssertionError("wake credited a retired or uncommitted allocation")
        if None not in reopened.checked:
            return session
    raise AssertionError("patrol exceeded the visit bound")


def experiment() -> dict[str, object]:
    """Vary the interrupted session and the length of the hot write burst."""
    count = len(COPIES)
    sessions = [trial(i, cut, hot) for i, cut, hot in
                product(range(1, count + 1), CUTS, range(count))
                if cut not in ("rewrite", "mapping") or i in (1, count)]
    if min(sessions) != count or max(sessions) != count + 2:
        raise AssertionError("missing exact-fit or last-visit patrol witness")
    return {"scope": "one-visit-per-wake", "copies": len(COPIES), "cuts": CUTS,
            "histories": len(sessions), "maximum_sessions": max(sessions)}
