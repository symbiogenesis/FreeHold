# SPDX-License-Identifier: Apache-2.0
"""[Scalar stop](../../docs/assurance/proof-reuse/hardware.md#stopped-scalar-authority-on-the-signed-development-image) controls."""

import tempfile
from functools import partial
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import boot_handoff, jsonc, roster_grants, roster_rebuild, roster_stops
from vos import capability_reachability_retirement as retirement


def _schedule() -> roster_stops.Schedule:
    root = TOOLS.parent.resolve()
    inputs = {}
    replay = roster_rebuild._replay(root, inputs)
    lifecycle = roster_grants._lifecycle(root, replay)
    inventory = roster_grants._inventory(root, inputs, replay, lifecycle)
    plan = roster_grants._plan(replay.report, inventory, lifecycle.symbols)
    prior = retirement.read_grants(root, inputs, replay, plan)
    profile = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if not (isinstance(profile, dict) and isinstance(platform := profile["platform"], dict)
            and isinstance(plane := platform["revocation"], dict)):
        raise TypeError("missing profile")
    return roster_stops.Schedule(replay.report, lifecycle, prior["observations"], plane)


def _controls() -> None:
    schedule = _schedule()
    stops = schedule.stops
    ensure([stop.label for stop in stops.values()] ==
           ["reset", "kernel", *(["dispatch", "interrupt", "saved"] * 3),
            "publication", "filtered", "fresh", "clear", "cleared",
            *(["dispatch", "interrupt", "saved"] * 3), "storage", "copy"], "incorrect stop selection")
    ensure([order for order, stop in stops.items() if stop.label in ("clear", "cleared")] == [2975455, 2975456],
           "wrong old register lifetime")
    schedule.stops = {0: stops[0]}
    observer = roster_stops.Observer(schedule)
    regs = roster_stops._reset()
    records = [f"H 0 {stops[0].pc}", *(f"C {i} {tag} {bits}" for i, (tag, bits) in enumerate(regs)),
               *(f"B {i} 0" for i in range(schedule.words)), "E 0", ""]
    data = "\n".join(records)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        path = work / "stop.0"
        path.write_bytes(data.encode())
        _refuse(partial(observer.finish, work), "incomplete instruction")
        _refuse(partial(observer.feed, "I", 0, (stops[0].pc + 4, 1)), "unexpected instruction")
        observer.feed("I", 0, (stops[0].pc, 1))
        ensure(observer.finish(work)[0]["capture"] == data, "incomplete stop output")
        for altered, reason in (
                (data[:-1], "truncated"),
                (data.replace("E 0\n", ""), "incomplete tag scan"),
                (data.replace("C 1 ", "C 2 "), "invalid register"),
                (data.replace("B 1 0\n", ""), "bitmap index"),
                (data.replace("B 2 0", "B 2 1"), "revocation state"),
                (data.replace("C 4 0", "C 4 1"), "reset registers"),
                (data.replace("C 11 0 4096", "C 11 0 0"), "reset registers"),
                (data.replace("E 0", "M 8 1\nE 1"), "initial tags"),
                (data.replace("E 0", "M 8 1\nM 8 1\nE 2"), "invalid tagged slot"),
                (data.replace("E 0", "M 3 1\nE 1"), "invalid tagged slot"),
                (data.replace("E 0", "E 0\nE 0"), "invalid or missing"),
                (data.replace("H 0 ", "H 1 "), "wrong scalar stop order")):
            path.write_bytes(altered.encode())
            _refuse(partial(observer.finish, work), reason)
        path.write_bytes(data.encode())
        observer.expected.clear()
        observer.feed("W", None, (8, 8, 1, 42))
        observer.feed("I", 0, (stops[0].pc, 1))
        _refuse(partial(observer.finish, work), "RAM differs")
        observer.expected.clear()
        observer.feed("W", None, (11, 1, 0, 0))
        observer.feed("X", None, (3, 0, 0))
        observer.feed("I", 0, (stops[0].pc, 1))
        _refuse(partial(observer.finish, work), "register 3 differs")


def cases() -> list[Case]:
    return [Case("stopped scalar state must match the installed grant schedule and commit stream", _controls)]
