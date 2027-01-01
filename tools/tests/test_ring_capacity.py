# SPDX-License-Identifier: Apache-2.0
"""Generate paired-slot saturation histories from each declared ring and operation."""

from collections.abc import Callable
from functools import partial
from typing import TYPE_CHECKING

from tests.harness import Case, ensure
from vos import corpus, ring
from vos.ring_capacity import CompletionWindow, Publication, Result

if TYPE_CHECKING:
    from vos.ring import Operation, World


def _reject(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except ValueError as exc:
        ensure(reason in str(exc), f"wrong refusal: {exc}")
    else:
        raise AssertionError(f"expected {reason}")


def _submit(window: CompletionWindow, op: Operation, ident: int, *,
            malformed: bool = False) -> Publication:
    slot = window.indices[0] % window.capacity
    key = window.publish(slot, ident, op["name"], malformed=malformed)
    if key is None:
        raise AssertionError("free slot blocked")
    return key


def _normal(window: CompletionWindow, op: Operation, key: Publication) -> Result:
    window.accept(key)
    if policy := op["cancellation"]:
        window.advance(key, policy["commit_index"])
    window.terminal(key, key.number % window.capacity, "ok")
    return Result(key, "ok", op["cancellation"] is not None)


def _prefix(world: World, op: Operation, room: int) -> tuple[CompletionWindow, list[Result]]:
    # Cross both the physical slot and encoded index wraps in the last batch.
    window = CompletionWindow(world, start=world["ring"]["index_span"] - world["ring"]["capacity"] + 1)
    expected: list[Result] = []
    for number in range(window.capacity - room):
        key = _submit(window, op, number + 1)
        expected.append(_normal(window, op, key))
        ensure(window.obligations == (0, number + 1), "unread reply freed capacity")
    return window, expected


def _full(window: CompletionWindow, op: Operation) -> None:
    before = window.indices, window.obligations
    ensure(sum(window.obligations) == window.capacity, "missing reply obligation")
    ensure(window.publish(None, 0, op["name"], malformed=True) is None, "partial enqueue")
    _reject(partial(_submit, window, op, 0, malformed=True), "overwrite")
    ensure((window.indices, window.obligations) == before, "would_block mutated the ring")


def _drain(window: CompletionWindow, expected: list[Result]) -> None:
    for item in expected:
        slot = item.publication.number % window.capacity
        ensure(window.consume(slot) == item, "reply lost or delivered to another slot")
    ensure(window.obligations == (0, 0) and window.indices[0] == window.indices[1],
           "published work left unresolved")


def _mixed_batch(world: World, op: Operation, count: int) -> None:
    window, expected = _prefix(world, op, count)
    last = _submit(window, op, 0, malformed=count == 1)
    # Duplicate the live ID in the last position, even if the original
    # finishes before the duplicate is validated.
    batch = [last]
    for index in range(1, count):
        batch.append(_submit(window, op, 0 if index == count - 1 else window.capacity + index))
        ensure(window.obligations == (index + 1, window.capacity - count), "batch lost a member")
    _full(window, op)
    for key in batch[:-1]:
        expected.append(_normal(window, op, key))
    bad = batch[-1]
    slot = bad.number % window.capacity
    _reject(partial(window.accept, bad), "invalid acceptance")
    _reject(partial(window.terminal, bad, slot, "invalid", payload_changed=True), "payload effect")
    _reject(partial(window.terminal, bad, slot, "invalid", holders=1), "held reply")
    _reject(partial(window.terminal, bad, (slot + 1) % window.capacity, "invalid"), "misplaced")
    _full(window, op)
    # Withhold just the refusal. Earlier replies must still be distinct.
    for item in expected:
        ensure(window.consume(item.publication.number % window.capacity) == item, "wrong prefix")
    _reject(partial(window.consume, slot), "premature")
    window.terminal(bad, slot, "invalid")
    _reject(partial(window.terminal, bad, slot, "invalid"), "duplicate")
    _drain(window, [Result(bad, "invalid", False)])


def saturation() -> None:
    for world in ring.declaration(corpus.find_root())["worlds"]:
        limits = world["ring"]
        short: World = {**world, "ring": {**limits, "completion_capacity": limits["capacity"] - 1}}
        _reject(partial(CompletionWindow, short), "composition")
        maximum = (1 << (8 * world["encoding"]["generation_bytes"])) - 1
        final: World = {**world, "ring": {**limits, "session_generation": maximum}}
        old = CompletionWindow(final)
        _reject(partial(old.restart, revoked=True, quiesced=True, elapsed=0), "unsafe restart")
        for op in world["operations"]:
            for count in range(1, limits["max_batch_size"] + 1):
                _mixed_batch(world, op, count)


def _race(world: World, op: Operation, point: int, cut: str) -> None:
    window, expected = _prefix(world, op, 1)
    key = _submit(window, op, 0)
    slot = key.number % window.capacity
    policy = op["cancellation"]
    if point >= 0:
        window.accept(key)
    if point > 0:
        window.advance(key, point)
    _full(window, op)
    committed = policy is not None and point >= policy["commit_index"]
    answer = "not_live" if policy is None else "too_late" if committed else "cancelled"
    ensure(window.cancel(key.generation, 0) == answer, "wrong side of commit")
    ensure(window.obligations == (1, window.capacity - 1), "control used a reply slot")
    if point < 0 and policy is None:
        window.accept(key)
    status = "cancelled" if answer == "cancelled" else "ok"
    if cut != "before":
        _reject(partial(window.terminal, key, slot,
                        "ok" if status == "cancelled" else "cancelled"), "terminal transition")
        window.terminal(key, slot, status)
        ensure(window.cancel(key.generation, 0) == "not_live", "terminal target still live")
        _full(window, op)
    expected.append(Result(key, "peer_restarted" if cut == "before" else status, committed))
    if cut == "drain":
        _drain(window, expected)
        # Reuse the actual slot, ID, generation and wrapped index. A stale
        # result still belongs to the first publication.
        for _ in range(window.span - 1):
            _drain(window, [_normal(window, op, _submit(window, op, 1))])
    else:
        _reject(partial(window.restart, revoked=False, quiesced=True, elapsed=0), "unsafe restart")
        _reject(partial(window.restart, revoked=True, quiesced=False, elapsed=0), "unsafe restart")
        bound = policy["quiescence_bound"] if policy else 0
        if policy and cut == "before":
            _reject(partial(window.restart, revoked=True, quiesced=True, elapsed=bound + 1),
                    "deadline missed")
        ensure(window.restart(revoked=True, quiesced=True, elapsed=bound) == expected,
               "lost result or erased commit across restart")
        ensure(window.indices == (0, 0), "restart left stale indices")
    fresh = _submit(window, op, 0)
    ensure(fresh.number % window.span == key.number % window.span, "wrong reuse position")
    if cut != "drain":
        ensure(fresh.generation == key.generation + 1, "generation not rotated")
        ensure(window.cancel(key.generation, 0) == "not_live", "old cancel reached new ID")
    window.accept(fresh)
    if policy:
        window.advance(fresh, policy["commit_index"])
    _reject(partial(window.terminal, key, slot, "ok"), "stale")
    window.terminal(fresh, slot, "ok")
    _drain(window, [Result(fresh, "ok", policy is not None)])


def cancellation_and_restart() -> None:
    for world in ring.declaration(corpus.find_root())["worlds"]:
        for op in world["operations"]:
            policy = op["cancellation"]
            for point in range(-1, (policy["points"] if policy else 0) + 1):
                for cut in ("before", "after", "drain"):
                    _race(world, op, point, cut)


def cases() -> list[Case]:
    return [Case("paired-slot-saturation", saturation),
            Case("cancellation-restart-at-capacity", cancellation_and_restart)]
