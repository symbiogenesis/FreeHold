# SPDX-License-Identifier: Apache-2.0
"""Controls for the [supervisor grant checks](../vos/roster_permissions.py)."""

from dataclasses import replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import (
    boot,
    boot_handoff,
    composition_copy,
    jsonc,
    roster_grants,
    roster_permissions,
    roster_rebuild,
    roster_stops,
    supervisor_context,
)
from vos import capability_reachability_retirement as retirement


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


def _stops() -> None:
    root = TOOLS.parent.resolve()
    inputs = {}
    replay = roster_rebuild._replay(root, inputs)
    lifecycle = roster_grants._lifecycle(root, replay)
    inventory = roster_grants._inventory(root, inputs, replay, lifecycle)
    plan = roster_grants._plan(replay.report, inventory, lifecycle.symbols)
    grants = retirement.read_grants(root, inputs, replay, plan)["observations"]
    profile = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if not (isinstance(profile, dict) and isinstance(platform := profile["platform"], dict)
            and isinstance(plane := platform["revocation"], dict)):
        raise TypeError("missing profile")
    ordinary = roster_permissions.ordinary(root, inputs)
    capture, _ = composition_copy._retained_report(
        root, inputs, "docs/implementation/retained-evidence/q49b-fault-stops-20261231/report.json",
        "e96191b7db400cd6ab0bd01e0ec59a7cccdf18089d4da8fc74625668be3ad2cb")
    ensure(capture["ordinary_manifest_sha256"] == roster_permissions._ORDINARY
           and all(capture[key] == value for key, value in ordinary.items()
                   if key not in {"inputs_sha256", "simulator_sha256", "simulator_build_sha256"})
           and len(capture["cases"]) == 10, "stopped execution differs from the ordinary diagnostics")
    for index, (case, group) in enumerate(zip(ordinary["cases"], capture["authority_stops"], strict=True)):
        visit, number = divmod(index, 2)
        probe = roster_permissions.variant(replay, lifecycle, visit, 10 + number)
        build = partial(roster_permissions.FaultStops, replay.report, lifecycle, grants, plane, probe)
        _refuse(partial(build, case | {"store_pc": case["store_pc"] + 4}), "different ordinary")
        schedule = build(case)
        ensure([row["stage"] for row in group["states"]] == ["store", "handler", "saved", "scrubbed"],
               "incomplete fault observations")
        for row, (order, stop) in zip(group["states"], schedule.stops.items(), strict=True):
            state = roster_stops.read(row["capture"], schedule.words)
            ensure(row["order"] == state.order == order and row["stage"] == stop.label and row["pc"] == state.pc
                   and row["tagged_words"] == len(state.tagged), "misidentified stop")
            schedule.check(state)
            _refuse(partial(schedule.check, replace(state, pc=state.pc + 4)), "wrong permission stop")
            bitmap = list(state.bitmap)
            bitmap[schedule.word] ^= 1
            _refuse(partial(schedule.check, replace(state, bitmap=tuple(bitmap))), "permission bitmap")
            saved = stop.label in ("saved", "scrubbed")
            for reg in (2, 5, 6, 7, 10, 11, 12, 20, 30, 31, 32, 33, 34, 35, 36):
                registers = list(state.registers)
                _, bits = registers[reg]
                registers[reg] = (1, bits ^ 1)
                _refuse(partial(schedule.check, replace(state, registers=tuple(registers))),
                        "trap authority" if reg >= 32 else "general registers" if saved else "grants or operands")
            if saved:
                tags = state.tagged.copy()
                tags[schedule.frame + 256] ^= 4
                _refuse(partial(schedule.check, replace(state, tagged=tags)), "tagged frame")
            if stop.label == "handler":
                tags = state.tagged.copy()
                del tags[min(tags)]
                _refuse(partial(schedule.check, replace(state, tagged=tags)), "tagged RAM")
                registers = list(state.registers)
                registers[4] = (0, registers[4][1] ^ 1)
                _refuse(partial(schedule.check, replace(state, registers=tuple(registers))), "general register")
        writes = [tuple(row) for row in group["save_writes"]]
        schedule.finish(case, writes)
        _refuse(partial(schedule.finish, case | {"trace_digest": "changed"}, writes), "ordinary execution")
        _refuse(partial(schedule.finish, case, writes[1:]), "saved supervisor stores")
        _refuse(partial(schedule.finish, case, writes[::-1]), "saved supervisor stores")
        for i, store in enumerate(writes):
            changed = writes.copy()
            changed[i] = (*store[:-1], store[-1] ^ 1)
            _refuse(partial(schedule.finish, case, changed), "saved supervisor stores")
    composition_copy._stable(inputs)


def cases() -> list[Case]:
    return [Case("supervisor publication identity and deadlines", _publications),
            Case("supervisor test image change inventory", _images),
            Case("supervisor simulator and guest verdicts", _verdict),
            Case("stopped grants and trap authority across refused supervisor stores", _stops)]
