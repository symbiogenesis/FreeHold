# SPDX-License-Identifier: Apache-2.0
"""Exercise the independent bus, load and retired-register controls on retained references."""

from dataclasses import replace

from tests.harness import TOOLS, Case, ensure
from vos import capability_observer, rtltrace, trace
from vos import rtl_execution as execution


def _observations() -> None:
    program = execution._program(TOOLS.parent, "filtered")
    events: list[str] = []
    for order, group in enumerate(trace.instruction_groups(program.golden)):
        _, pc, word = group[0].split()
        events.append(f"F {pc} {word}")
        if len(group) == 3:
            _, addr, _, tag, bits = group[1].split()
            _, rd, xtag, result = group[2].split()
            events.append(f"L {order} {pc} 0 {addr} {tag}{bits} {rd} {xtag}{result}")
        elif len(group) == 2 and group[1].startswith("W "):
            events.extend((group[1], f"B {group[1].split()[1]}"))
    events.append(f"EXIT {program.tohost:016X}")
    log = "\n".join(events)
    observed = execution._observations(program, log, False)
    frame = rtltrace.carry_normalized_v2(program.golden)
    capability_observer.compare(program.golden, frame, observed)
    replay = f"REPLAY {events[0].split()[1]}"
    retried = "\n".join((events[0], replay, log))
    ensure(execution._observations(program, retried, False) == observed, "matched fetch replay")
    path = next(row for row in events if row.startswith("L "))
    for broken in (log.removeprefix(events[0]), log.removesuffix(events[-1]),
                   log.replace("B ", "F ", 1), log.replace(" 8 1 ", " 8 0 ", 1),
                   log.replace(path, path.replace(" 0 ", " 1 ", 1)),
                   retried.replace(events[0], events[1], 1), f"{events[0]}\n{log}"):
        try:
            execution._observations(program, broken, False)
        except ValueError:
            continue
        raise AssertionError("changed fetch, path or store accepted")

    baseline = execution.Capture(frame, observed)
    first, second = observed
    changed = frame.replace(b"X 13 0 ", b"X 13 1 ", 1)
    wrong = execution.Capture(changed, observed)
    delivery = execution.Capture(changed, [replace(first, delivered=first.memory), second])
    for control, kind, reason in ((wrong, "probe", "write probe"),
                                  (delivery, "delivery", "register delivery")):
        ensure(execution._check_control(program, baseline, control, kind, first.order) == reason,
               "seed diagnosis")
        for invalid in (baseline, replace(control, samples=[second, first])):
            try:
                execution._check_control(program, baseline, invalid, kind, first.order)
            except ValueError:
                continue
            raise AssertionError("missing or misattributed control passed")


def cases() -> list[Case]:
    return [Case("observed-bus-and-load-controls", _observations)]
