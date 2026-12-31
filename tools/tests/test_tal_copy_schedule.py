# SPDX-License-Identifier: Apache-2.0
"""Controls for [overlap and wake decisions](../../docs/implementation/contracts/production-admission.md#overlapping-publication-consumption-and-sleep)."""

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


def _placements() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    reports = []
    for placement in ("lower", "upper"):
        trial = schedule.Trial(*_inputs(product, placement, product.body), product.config)
        report = schedule.schedules(trial)
        coverage(report)
        ensure(not trial.machine.cells, "schedule inputs were modified")
        reports.append(report)
    ensure(reports[0] == reports[1], "translated bodies disagree on copy schedules")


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


def cases() -> list[Case]:
    return [Case("publication versus take, arm and recheck at both placements", _placements),
            Case("changed copy wake, ordering, publication and release", _controls)]
