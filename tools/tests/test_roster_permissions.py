# SPDX-License-Identifier: Apache-2.0
"""Controls for the [supervisor grant checks](../vos/roster_permissions.py)."""

from dataclasses import replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import boot, roster_grants, roster_permissions, roster_rebuild, supervisor_context


def _publications() -> None:
    replay = roster_rebuild._replay(TOOLS.parent, {})
    rows = replay.report["observations"]["lifecycle"]["acknowledgments"]
    ensure([row["words"][0] for row in rows] == [0, 1, 2, 2, 3], "missing retirement or restart acknowledgment")
    prior: list[dict[str, int]] = []
    now = supervisor_context.ACK.index("NOW")
    deadline = supervisor_context.ACK.index("DEADLINE")
    for visit, row in enumerate(rows):
        expected = row["words"]
        live = expected.copy()
        live[now] += 50
        if visit >= 2:
            live[deadline] += 50
        current = roster_permissions._publication(tuple(live), expected, prior)
        ensure(current["sequence"] == live[0] and current["now"] == live[now], "lost publication")
        for index in range(len(live)):
            changed = live.copy()
            if index == now:
                changed[index] = prior[-1]["now"] if prior else 0
            else:
                changed[index] ^= 1
            _refuse(partial(roster_permissions._publication, tuple(changed), expected, prior), "acknowledgment")
        prior.append(current)


def _images() -> None:
    root = TOOLS.parent.resolve()
    replay = roster_rebuild._replay(root, {})
    lifecycle = roster_grants._lifecycle(root, replay)
    text = lifecycle.sections[1]
    offset = replay.layout.offsets[1]
    images: set[bytes] = set()
    for visit in range(5):
        for register in (10, 11):
            trial = roster_permissions.variant(replay, lifecycle, visit, register)
            restored = bytearray(trial.blob)
            for word in trial.changes:
                i = word["offset"]
                pc = text.addr + i - offset
                ensure(word["pc"] == pc and (pc == trial.labels["hook"] or
                       text.addr + len(text.data) - 128 <= pc < text.addr + len(text.data)), "unexpected test site")
                ensure(int.from_bytes(restored[i:i + 4], "little") == word["after"], "unrecorded instruction")
                restored[i:i + 4] = word["before"].to_bytes(4, "little")
            ensure(restored == replay.payload, "test changed bytes outside the declared words")
            images.add(trial.blob)
    ensure(len(images) == 10, "duplicate supervisor tests")


def _verdict() -> None:
    events = ["ENTER kernel", "ENTER supervisor", "TRAP", "ENTER supervisor", "TRAP",
              "HTIF 0 8 0000000000000015", "EXIT 10"]
    projection = boot.Projection(events, 0, 0, "", "FAILURE: 10 (0x0000000a)", 10, b"", [], None)
    run = boot.Observation(projection, b"", 1, False, 0.0)
    roster_permissions._result(run, 0)
    for changed in (replace(run, returncode=10), replace(run, returncode=0), replace(run, timed_out=True),
                    replace(run, projection=replace(projection, htif_exit=1)),
                    replace(run, projection=replace(projection, verdict="FAILURE: 1")),
                    replace(run, projection=replace(projection, events=events[:-1]))):
        _refuse(partial(roster_permissions._result, changed, 0), "unexpected supervisor result")


def cases() -> list[Case]:
    return [Case("supervisor publication identity and deadlines", _publications),
            Case("supervisor test image change inventory", _images),
            Case("supervisor simulator and guest verdicts", _verdict)]
