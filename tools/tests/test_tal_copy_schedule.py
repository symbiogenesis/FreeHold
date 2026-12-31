# SPDX-License-Identifier: Apache-2.0
"""Controls for [overlap and wake decisions](../../docs/implementation/contracts/production-admission.md#overlapping-publication-consumption-and-sleep)."""

from collections import Counter
from dataclasses import replace
from functools import partial
from math import comb

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_tal_copy_flow import _inputs
from vos import copy_replay, dialect, tal_copy_decode
from vos import tal_copy_schedule as schedule


def coverage(result: dict[str, int]) -> None:
    # Empty: publication precedes the first consumer load in seven
    # orders (the exchange can go anywhere in the consumer sequence).
    # Full: two producer loads can both precede release in six orders.
    choices = 2 * 2
    early = 7
    refused = comb(4, 2)
    empty = comb(9, 4) - 6 + early
    full = comb(10, 4) - sum((i + 1) * comb(8 - i, 2) for i in range(3)) + refused
    ensure(result["orders"] == choices * (empty + full)
           and result["immediate_deliveries"] == choices * early
           and result["full_refusals"] == choices * refused
           and result["reused_slots"] == choices * (full - refused)
           and result["pending_at_sleep"] == 204 and result["signals"] == 848
           and 0 < result["drains"] < result["representatives"] < result["orders"],
           "lost an SC order or decision")


def partial_coverage(result: dict[str, int], capacity: int) -> None:
    largest = capacity - 1
    # Two producer loads before the third consumer event keep the old
    # ID live. After release, the two producer stores follow both loads.
    stale = comb(4, 2)
    fresh = comb(10, 4)
    reuse = fresh - sum((i + 1) * comb(8 - i, 2) for i in range(3))
    # A match after the oldest always refuses, leaving just two loads.
    duplicates = (largest - 1 + largest - 2) * comb(8, 2)
    # With an initially clear arm only an exchange after arm signals.
    # Count producer completions before arm by preceding consumer events.
    early = sum(comb(3 + i, i) for i in range(4))
    # A pending request at sleep requires a single initial item and
    # publication after the fifth consumer event, the head recheck.
    late = sum(comb(4 + i, i) * (5 - i) for i in range(3))
    ensure(result["occupancies"] == largest
           and result["orders"] == 2 * (largest * (fresh + reuse + stale) + duplicates)
           and result["stale_refusals"] == 2 * largest * stale
           and result["reused"] == 2 * largest * reuse
           and result["fresh_publications"] == 2 * largest * fresh
           and result["live_refusals"] == 2 * duplicates
           and result["signals"] == largest * (2 * (fresh + reuse) - early - 4)
           and result["pending_at_sleep"] == 2 * (2 * late - 3 * stale)
           and 0 < result["representatives"] < result["orders"],
           f"incomplete partial-window coverage: {result}")


def _placements() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    reports = []
    for placement in ("lower", "upper"):
        trial = schedule.Trial(*_inputs(product, placement, product.body), product.config)
        report = schedule.schedules(trial)
        coverage(report)
        windows = schedule.partial_windows(trial)
        partial_coverage(windows, product.config.capacity)
        cuts = schedule.restarts(trial)
        restart_coverage(cuts)
        ensure(not trial.machine.cells, "schedule inputs were modified")
        reports.append((report, windows, cuts))
    ensure(reports[0] == reports[1], "translated bodies disagree on copy schedules")


def restart_coverage(cuts: dict[str, int]) -> None:
    # Initial state, five guards, five reservation effects, two byte
    # pairs, length, validation, and the two lifecycle accesses.
    hidden = 1 + 5 + 5 + 2 * 2 + 4
    visible = 3  # Head, indivisible exchange, caller's signal.
    ensure(cuts == {"hidden": 3 * hidden, "visible": 3 * visible, "recoveries": 3 * (hidden + 2 * visible)},
           "missing cut or post-publication drain")


def _restart_controls() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    trial = schedule.Trial(*_inputs(product, "upper", product.body), product.config)
    machine = trial.machine
    base = min(machine.code)
    init = trial.entries["vos_copy_init_generation"]
    compare, = (pc for pc, w in machine.code.items() if (w.op, w.args) == ("xor", (11, 14, 10)))
    publish = next(pc for pc, w in machine.code.items() if (w.op, w.args) == ("sb", (6, 0, 5)))
    for pc, op, args, reason in (
            (init, "bne", [0, 0, machine.code[init].args[2]], "zero generation"),
            (init + 32, "sw", [11, 4, 10], "incomplete slot reset"),
            (compare, "xor", [11, 14, 14], "uninitialized or mismatched payload"),
            (publish, "sb", [0, 0, 5], "wrong publication at interruption"),
    ):
        data = bytearray(product.body)
        data[pc - base:pc - base + 4] = dialect.encode(op, args, pc).to_bytes(4, "little")
        changed = replace(machine, code=tal_copy_decode.extent(bytes(data), base))
        _refused(partial(schedule.restarts, replace(trial, machine=changed)), reason)


def _controls() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    trial = schedule.Trial(*_inputs(product, "lower", product.body), product.config)
    machine = trial.machine
    base = min(machine.code)
    for entry, op, before, after, reason in (
            ("vos_copy_prepare_sleep", "fence", (3, 3), [3, 1], "arm, fence or recheck"),
            ("vos_copy_prepare_sleep", "sw", (5, 4, 10), [0, 4, 10], "at arm"),
            ("vos_copy_prepare_sleep", "lbu", (5, 0, 10), [5, 1, 10], "at recheck"),
            ("vos_copy_prepare_sleep", "sltiu", (10, 10, 1), [10, 10, 0], "recheck decision"),
            ("vos_copy_submit", "sb", (6, 0, 5), [0, 0, 5], "at publish"),
            ("vos_copy_submit", "sw", (6, 0, 5), [0, 0, 5], "signal result"),
            ("vos_copy_take", "sb", (6, 1, 5), [0, 1, 5], "at release"),
    ):
        pc = next(pc for pc, w in machine.code.items() if pc >= trial.entries[entry] and (w.op, w.args) == (op, before))
        data = bytearray(product.body)
        data[pc - base:pc - base + 4] = dialect.encode(op, after, pc).to_bytes(4, "little")
        changed = replace(machine, code=tal_copy_decode.extent(bytes(data), base))
        _refused(partial(schedule.schedules, replace(trial, machine=changed)), reason)


def _partial_controls() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    trial = schedule.Trial(*_inputs(product, "lower", product.body), product.config)
    machine = trial.machine
    base = min(machine.code)
    match, = (pc for pc, w in machine.code.items() if w.op == "bne" and w.args[:2] == (13, 14))
    release, = (pc for pc, w in machine.code.items() if (w.op, w.args) == ("sw", (13, 0, 14)))
    request, = (pc for pc, w in machine.code.items() if (w.op, w.args) == ("sw", (15, 0, 14)))
    for pc, op, args, reason in (
            (match - 20, "addi", [14, 0, 8], "outside the acquired window"),
            (match, "beq", list(machine.code[match].args), "outside the acquired window"),
            (release, "sw", [13, 8, 14], "consumer wrote"),
            (request, "sw", [0, 0, 14], "wrong remaining copy request"),
    ):
        data = bytearray(product.body)
        data[pc - base:pc - base + 4] = dialect.encode(op, args, pc).to_bytes(4, "little")
        changed = replace(machine, code=tal_copy_decode.extent(bytes(data), base))
        _refused(partial(schedule.partial_windows, replace(trial, machine=changed)), reason)


def _reduction() -> None:
    """For two live items compare every merged order with the grouped execution."""
    product = copy_replay._load(TOOLS.parent, {})
    trial = schedule.Trial(*_inputs(product, "lower", product.body), product.config)
    producer, consumer = schedule._actors(trial)
    cursor = trial.config.span - 1
    initial, items = schedule._initial(trial, cursor, 2, 0)
    for index, mode in enumerate(("release", "duplicate", "fresh")):
        outcomes: Counter[tuple[object, ...]] = Counter()
        for groups, sign in ((schedule._classes(mode, partial=True), 1),
                             (((order, 1) for order in schedule._orders(mode)), -1)):
            for order, weight in groups:
                cells = initial.copy()
                producer.machine.cells = consumer.machine.cells = cells
                queue, tail, signal, sleep = schedule._overlap(
                    producer, consumer, order, cursor, items, 0, schedule._ID + index)
                outcomes[tuple(queue), tail, signal, sleep, tuple(sorted(cells.items()))] += sign * weight
        ensure(bool(outcomes) and not any(outcomes.values()), f"grouped {mode} schedules changed a terminal state")


def cases() -> list[Case]:
    return [Case("overlap orders and restart cuts at both placements", _placements),
            Case("same outcomes and complete memory with and without order reduction", _reduction),
            Case("duplicate scans and delivery across partial windows", _partial_controls),
            Case("changed generation checks, reset and publication at interruption", _restart_controls),
            Case("changed copy wake, ordering, publication and release", _controls)]
