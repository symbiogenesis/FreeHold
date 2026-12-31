# SPDX-License-Identifier: Apache-2.0
"""Check [privileged slot histories](../vos/roster_cleanup.py#Observer) under individual effect changes."""

from functools import partial

from tests.harness import Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import roster_cleanup


def _slots() -> None:
    history = [("W", (80, 8, 1, 1)), ("W", (88, 8, 1, 2)), ("R", (80, 8, 1, 1)), ("R", (88, 8, 1, 2)),
               ("W", (80, 8, 0, 0)), ("W", (88, 8, 0, 0))]

    def replay(rows: list[tuple[str, tuple[int, int, int, int]]]) -> dict[str, dict[str, int]]:
        observer = roster_cleanup.Observer(0)
        for order, (kind, fields) in enumerate(rows):
            observer.feed("I", order, (order * 4, 0))
            observer.feed(kind, None, fields)
        return observer.finish()

    result = replay(history)
    ensure(result["storage_data"]["clear"] == 4 and result["storage_sentry"]["clear"] == 5, "bad clear order")
    for index, (kind, (addr, width, tag, bits)) in enumerate(history):
        reason = ("tagged installation", "wrong privileged reload", "not cleared")[index // 2]
        for fields, expected in (((addr, 4, tag, bits), "partial"), ((addr, width, tag ^ 1, bits), reason)):
            _refuse(partial(replay, history[:index] + [(kind, fields)] + history[index + 1:]), expected)
        if index >= 2:
            changed = (addr, width, tag, bits ^ 1)
            _refuse(partial(replay, history[:index] + [(kind, changed)] + history[index + 1:]), reason)
        _refuse(partial(replay, history + [(kind, (addr, width, tag, bits))]), "after clearing")
    _refuse(partial(replay, history[:-1]), "incomplete")
    _refuse(partial(replay, history[:2] + history[4:]), "before reload")


def cases() -> list[Case]:
    return [Case("privileged copy lifetime and erasure", _slots)]
