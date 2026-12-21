# SPDX-License-Identifier: Apache-2.0
"""Prepared-stock accounting against executed host allocator histories."""

from collections.abc import Callable
from itertools import product

from tests.harness import Case, ensure
from vos import elastic_pool as pool
from vos import elastic_pool_campaign as campaign
from vos import pool_prepared_stock as stock


def refused(call: Callable[[], object], reason: str) -> None:
    try:
        call()
    except stock.StockError as exc:
        ensure(reason in str(exc), f"wrong refusal: {exc}")
    else:
        raise AssertionError(f"accepted without {reason}")


def allocate_three() -> pool.Pool:
    standing = pool.fixture()
    for cls in (0, 0, 1):
        standing.allocate(1, cls, 0)
    return standing


def prepared(before: int, base: int, length: int) -> tuple[stock.Action, ...]:
    return stock.Action(before, "prepare", base, length), stock.Action(before, "publish", base)


def run(standing: pool.Pool, actions: tuple[stock.Action, ...], *, background: int = 64,
        deadline: int = 0, fallback: bool = False) -> stock.Comparison:
    return stock.compare(standing.plan, tuple(standing.history), actions,
                         background_bytes=background, request_bytes=deadline, eager_fallback=fallback)


def ordered_stock_and_charge() -> None:
    standing = allocate_three()
    actions = (*prepared(0, 64, 16), *prepared(0, 80, 16), stock.Action(2, "frame"),
               *prepared(4, 96, 32))
    result = run(standing, actions, background=32)
    ensure(result.frame_work == (32, 32) and result.reserved_bytes == 64,
           "frame work or full backing omitted")
    ensure(result.prepared_supported and not result.eager_supported,
           "declared request zero-work budget not checked")
    ensure(tuple((r.position, r.cls, r.ready_before, r.eager_bytes, r.prepared_bytes)
                 for r in result.requests) == ((0, 0, 2, 16, 0), (2, 0, 1, 16, 0), (4, 1, 1, 32, 0)),
           "stock consumed at wrong class or request boundary")
    ensure(result.classes == (stock.ClassResult(0, 2, 32, 1, 2, 2, 0, 0, 16),
                              stock.ClassResult(1, 1, 32, 1, 1, 1, 0, 0, 32)),
           "class reserve, peak preparation or prefix accounting differs")


def misses_do_not_borrow_or_hide_work() -> None:
    standing = allocate_three()
    actions = (*prepared(0, 64, 16), *prepared(0, 96, 32))
    result = run(standing, actions)
    ensure(result.requests[1].ready_before == 0 and result.requests[1].prepared_bytes is None,
           "small burst borrowed large-class stock")
    ensure(not result.prepared_supported and result.requests[2].prepared_bytes == 0,
           "miss not retained, or counterfactual loses later request")
    charged = run(standing, (*actions, stock.Action(2, "prepare", 80, 8)), deadline=8, fallback=True)
    ensure(charged.requests[1].prepared_bytes == 16 and not charged.prepared_supported,
           "unpublished partial work reduced full fallback charge")
    ensure(charged.frame_work == (56,), "partial preparation not charged")
    ensure(run(standing, actions, deadline=16, fallback=True).prepared_supported,
           "declared full-cost fallback should serve the unsupported burst")
    refused(lambda: run(standing, (*actions, stock.Action(3, "publish", 80))), "atomic Zero/Grant")
    # Stock arriving at the next atomic request boundary cannot serve the previous one.
    late = run(standing, (*prepared(0, 80, 16), *prepared(4, 96, 32)))
    ensure(late.requests[0].ready_before == 1 and late.requests[0].prepared_bytes is None,
           "moving the standing placement would break matched retirement identity")


def retirement_observation_and_two_generation_sweep() -> None:
    standing = pool.fixture()
    first, second = standing.allocate(1, 0, 0), standing.allocate(2, 0, 0)
    standing.write(first, 0, 7)
    standing.release(first)
    standing.clear_registers(first.slot)
    standing.barrier()
    standing.sweep_begin()
    standing.release(second)
    standing.clear_registers(second.slot)
    standing.barrier()
    standing.sweep_end()
    after_first = len(standing.history)
    # A second completed barrier cannot join or restart the first pass.
    nested: tuple[pool.Event, ...] = (*standing.history[:-1], ("SweepBegin", ()))
    refused(lambda: stock.compare(standing.plan, nested, (), background_bytes=0, request_bytes=0),
            "retirement phase")
    standing.allocate(3, 0, 0)
    standing.sweep_begin()
    standing.sweep_end()
    after_second = len(standing.history)
    standing.allocate(4, 0, 0)
    # No publication while live, pending, post-barrier, or in an active sweep.
    for boundary in range(4, after_first):
        refused(lambda boundary=boundary: run(standing, prepared(boundary, first.base, 16)), "requires reusable")
    # The first sweep completed, but the second retiree was not in its start set.
    refused(lambda: run(standing, prepared(after_first, second.base, 16)), "requires reusable")
    actions = (*prepared(0, first.base, 16), *prepared(0, second.base, 16),
               *prepared(after_first, first.base, 16), *prepared(after_second, second.base, 16))
    success = run(standing, actions)
    ensure(success.prepared_supported and success.frame_work == (64,),
           "complete observed sweeps failed to permit charged fresh preparation")
    ensure(success.classes[0].publications == success.classes[0].consumed == 4,
           "retirement reused stale ready publication")


def incomplete_reset_and_frame_budget() -> None:
    standing = pool.fixture()
    standing.allocate(1, 0, 0)
    half = stock.Action(0, "prepare", 64, 8)
    frame = stock.Action(0, "frame")
    publish = stock.Action(0, "publish", 64)
    refused(lambda: run(standing, (half, publish)), "complete zeroing")
    refused(lambda: run(standing, (half, half, publish), background=8), "frame budget")
    cross_frame = run(standing, (half, frame, half, publish), background=8)
    ensure(cross_frame.frame_work == (8, 8) and cross_frame.prepared_supported
           and cross_frame.classes[0].peak_preparing_bytes == 16,
           "in-progress slot lost at frame boundary")
    reset = stock.Action(0, "reset")
    refused(lambda: run(standing, (half, reset, half, publish)), "complete zeroing")
    lost = run(standing, (*prepared(0, 64, 16), reset))
    ensure(not lost.prepared_supported and lost.classes[0].discarded == 1
           and lost.frame_work == (16,), "reset kept stale readiness or erased charged work")
    refused(lambda: run(standing, (*prepared(0, 64, 16), publish)), "requires reusable")
    refused(lambda: run(standing, prepared(0, 112, 16)), "outside fixed slot")


def simultaneous_preparations_charge_whole_slots() -> None:
    actions = (stock.Action(0, "prepare", 64, 1), stock.Action(0, "prepare", 80, 16),
               stock.Action(0, "prepare", 96, 7), stock.Action(0, "publish", 80),
               stock.Action(0, "reset"))
    result = run(pool.fixture(), actions)
    ensure(result.frame_work == (24,) and result.classes == (
        stock.ClassResult(0, 2, 32, None, 1, 0, 1, 0, 32),
        stock.ClassResult(1, 1, 32, None, 0, 0, 0, 0, 32),
    ), "simultaneous preparation, reset or unrequested class accounting changed")


def strict_standing_observations() -> None:
    standing = allocate_three()
    observations = tuple(standing.history)

    def replay(history: tuple[pool.Event, ...]) -> stock.Comparison:
        return stock.compare(standing.plan, history, (), background_bytes=0, request_bytes=0)

    refused(lambda: replay(observations[1:]), "unpaired")
    refused(lambda: replay(observations[:-1]), "paired grant")
    refused(lambda: replay((observations[0], ("Grant", (1, 0, 64, 64, 32)), *observations[2:])),
            "reusable fixed slot and zero extent")
    refused(lambda: replay((*observations, ("SweepEnd", ()))), "retirement phase")
    refused(lambda: replay((*observations, *observations[:2])), "reusable fixed slot")
    refused(lambda: run(standing, (stock.Action(2, "frame"), stock.Action(0, "frame"))), "history order")
    refused(lambda: run(standing, (stock.Action(0, "frame"),) * (stock.MAX_STEPS + 1)), "finite bounds")


def matches_generated_standing_histories() -> None:
    # The existing campaign actually executes Pool operations, including held
    # slots and retirement/sweep interleavings. This runs an idealized
    # just-before-request schedule on the resulting successful observations.
    histories = campaign.histories()
    ensure(len(histories) > 20, "standing campaign unexpectedly empty")
    exercised = 0
    for history in histories:
        zeroes = [(position, base, length) for position, (kind, args) in enumerate(history)
                  if kind == "Zero" for base, length in (args,)]
        if not zeroes:
            continue
        actions = tuple(a for position, base, length in zeroes for a in prepared(position, base, length))
        work = sum(length for _, _, length in zeroes)
        plan = pool.fixture().plan
        candidate = stock.compare(plan, tuple(history), actions, background_bytes=work, request_bytes=0)
        baseline = stock.compare(plan, tuple(history), (), background_bytes=0, request_bytes=work,
                                 eager_fallback=True)
        ensure(candidate.prepared_supported and not candidate.eager_supported
               and candidate.frame_work == (work,), "prepared candidate diverged from host history")
        ensure(baseline.prepared_supported and baseline.eager_supported
               and sum(r.eager_bytes for r in baseline.requests) == work
               and all(r.eager_bytes == r.prepared_bytes for r in baseline.requests),
               "eager fallback disagrees with observed zeroes")
        exercised += len(zeroes)
    ensure(exercised > 30, "too few observed requests exercised")


def finite_prefix_oracle() -> None:
    standing = allocate_three()
    # Independent set accounting over all initial publication subsets, reset
    # cuts, budgets and fallback policies on the identical observed request order.
    bases = (64, 80, 96)
    lengths = (16, 16, 32)
    classes = (0, 0, 1)
    for mask, cut, deadline, fallback in product(range(8), range(4), (0, 16, 32), (False, True)):
        initial = {i for i in range(3) if mask & (1 << i)}
        actions = tuple(a for i in sorted(initial) for a in prepared(0, bases[i], lengths[i]))
        if cut < 3:
            actions += (stock.Action(2 * cut, "reset"),)
        result = run(standing, actions, deadline=deadline, fallback=fallback)
        available = initial.copy()
        expected: list[tuple[int, int | None, bool]] = []
        for i in range(3):
            if i == cut:
                available.clear()
            prefix_stock = sum(classes[j] == classes[i] for j in available)
            charge = 0 if i in available else lengths[i] if fallback else None
            expected.append((prefix_stock, charge, charge is not None and charge <= deadline))
            available.discard(i)
        ensure([(r.ready_before, r.prepared_bytes, r.prepared_in_budget) for r in result.requests] == expected,
               "request prefix and work oracle disagrees")
        ensure(result.frame_work == (sum(lengths[i] for i in initial),)
               and result.prepared_supported == all(ok for _, _, ok in expected),
               "frame budget or finite demand verdict disagrees")


def cases() -> list[Case]:
    return [Case(fn.__name__, fn) for fn in (
        ordered_stock_and_charge, misses_do_not_borrow_or_hide_work,
        retirement_observation_and_two_generation_sweep, incomplete_reset_and_frame_budget,
        simultaneous_preparations_charge_whole_slots,
        strict_standing_observations, matches_generated_standing_histories, finite_prefix_oracle,
    )]
