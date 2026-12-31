# SPDX-License-Identifier: Apache-2.0
"""Check [reverse grant lookups](../../docs/implementation/contracts/roster-holders.md) in the retained stops."""

import json
from copy import copy
from dataclasses import replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from tests.test_roster_stops import _schedule
from vos import roster_holders, roster_stops


def _controls() -> None:
    schedule = _schedule()
    path = TOOLS.parent / "docs/implementation/retained-evidence/q49b-stops-20261231/stops.json"
    rows = json.loads(path.read_bytes())["authority_stops"]
    states = [roster_stops.read(row["capture"], schedule.words) for row in rows]
    result = roster_holders.compare(schedule, states)
    stops = result["stops"]
    grants = result["grants"]
    ensure(len(stops) == 27 and len(grants) == 6 and not result["complete_authority"]
           and not result["handoff_complete"], "incorrect holder scope")
    ensure(result["tagged_ram_observations"] == 238 and result["loadable_ram_observations"] == 177
           and result["filtered_ram_observations"] == 61 and result["tagged_register_observations"] == 7,
           "incorrect holder counts across stops")
    selected = {row["stage"]: row["holders"] for row in stops}
    old = selected["filtered"][0]
    ensure(old["tagged_ram"] == old["filtered_ram"] == [2147550272, 2147555608, 2147556768]
           and old["loadable_ram"] == []
           and old["tagged_registers"] == [17] and old["untagged_registers"] == [16],
           "old reload must filter all three aliases and preserve the resident register")
    ensure(selected["publication"][0]["loadable_ram"] == old["tagged_ram"]
           and selected["clear"][0]["tagged_registers"] == [17]
           and selected["cleared"][0]["tagged_registers"] == []
           and selected["cleared"][3]["tagged_registers"] == [16], "wrong register lifetime")
    ensure(selected["copy"][3]["loadable_ram"] == [2147550296, 2147555608, 2147556768]
           and selected["copy"][0]["tagged_ram"] == [2147550272]
           and selected["copy"][0]["loadable_ram"] == [], "fresh replacement or stale copy lost")

    _refuse(partial(roster_holders.compare, schedule, states[:-1]), "unordered")
    _refuse(partial(roster_holders.compare, schedule, states[::-1]), "unordered")
    incomplete = copy(schedule)
    incomplete.stops = dict(list(schedule.stops.items())[:-1])
    _refuse(partial(roster_holders.compare, incomplete, states[:-1]), "unordered")
    changed = copy(schedule)
    changed.roots = schedule.roots | {grants[1]["slot"]: grants[1]["bits"] ^ (1 << 59)}
    _refuse(partial(roster_holders.compare, changed, states), "encoding")

    def refuse(index: int, altered: roster_stops.State, reason: str = "wrong holders") -> None:
        trial = states.copy()
        trial[index] = altered
        _refuse(partial(roster_holders.compare, schedule, trial), reason)

    refuse(0, replace(states[0], bitmap=states[0].bitmap[:-1]), "incomplete holder state")
    refuse(0, replace(states[0], registers=states[0].registers[:-1]), "incomplete holder state")
    # Every reported alias must matter, including every filtered RAM slot.
    for i, (state, row) in enumerate(zip(states, stops, strict=True)):
        for j, (grant, held) in enumerate(zip(grants, row["holders"], strict=True)):
            ensure(grant["bitmap_mask"] == 1 << j and grant["base"] == 0x80008000 + 8 * j
                   and held["loadable_ram"] + held["filtered_ram"] == held["tagged_ram"],
                   "wrong bitmap key or incomplete RAM partition")
            bitmap = list(state.bitmap)
            bitmap[schedule.word] ^= 1 << j
            refuse(i, replace(state, bitmap=tuple(bitmap)), "wrong revocation")
            for address in held["tagged_ram"]:
                ram = state.tagged.copy()
                del ram[address]
                refuse(i, replace(state, tagged=ram))
            for reg in held["tagged_registers"] + held["untagged_registers"]:
                registers = list(state.registers)
                registers[reg] = (1 - registers[reg][0], grant["bits"])
                refuse(i, replace(state, registers=tuple(registers)))

    # Same multiplicity with the roots swapped, a hidden alias after restart
    # and stale authority in any bank must each invalidate the comparison.
    end = states[-1]
    a, b = grants[:2]
    swapped = end.tagged | {a["slot"]: b["bits"], b["slot"]: a["bits"]}
    refuse(-1, replace(end, tagged=swapped))
    for grant in grants:
        refuse(-1, replace(end, tagged=end.tagged | {schedule.symbols["saved_clear"]: grant["bits"]}))
    for reg in range(len(end.registers)):
        registers = list(end.registers)
        registers[reg] = (1, schedule.old)
        refuse(-1, replace(end, registers=tuple(registers)))


def cases() -> list[Case]:
    return [Case("all issued grant copies must follow the installed restart and bitmap", _controls)]
