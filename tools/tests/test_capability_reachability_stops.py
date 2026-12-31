# SPDX-License-Identifier: Apache-2.0
"""Check the [retained stops](../../docs/assurance/proof-reuse/hardware.md#supervisor-authority-from-stopped-state)."""

from dataclasses import replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import capability_reachability_stops as supervisor
from vos import roster_stops


def _walks() -> None:
    result = supervisor.retained(TOOLS.parent.resolve())
    ensure(result["complete_authority"] is False and result["current_execution"] is False, "scope changed")
    walks = result["walks"]
    holders = result["holders"]
    ensure([row["order"] for row in holders["stops"]] == [row["order"] for row in result["contexts"]]
           and holders["handoff_complete"] is False and holders["complete_authority"] is False,
           "holder comparison differs from stopped context coverage")
    contexts = result["contexts"]
    for row in contexts[-2:]:
        ensure(row["tagged"] == {"supervisor_stack": 23, "saved_clear": 11, "restore_context": 5}
               and sum(map(len, row["remaining"].values())) == 39, "wrong privileged transfer inventory")
    ensure([row["mepcc"][0] for row in contexts[-2:]] == [1, 0], "missed storage MEPCC clear")
    ensure([w["phase"] for w in walks] == ["dispatch", "interrupt"] * 6, "missing walk")
    for w in walks[::2]:
        ensure({path["path"] for path in w["paths"]} == {(key,) for key in ("c2", "c10", "c11", "c12", "pcc")}
               and not w["tagged_granules"], "changed dispatch roots")
    ensure([w["tagged_granules"] for w in walks[1::2]] == [25, 25, 23, 23, 25, 23], "changed spills")
    ensure([sum(len(p["path"]) > 1 for p in w["paths"]) for w in walks[1::2]] == [15, 15, 12, 12, 15, 11],
           "lost a distinct memory witness")
    for w in walks:
        for role in ("c10", "c11"):
            expected = result["policy"][role]
            ensure(expected["permissions"] == ("global", "read") and expected in w["rights"],
                   f"lost or widened {role}")


def _change(state: roster_stops.State, index: int, word: int) -> roster_stops.State:
    registers = list(state.registers)
    registers[index] = (1, word)
    return replace(state, registers=tuple(registers))


def _controls() -> None:
    schedule, policy, capture, _ = supervisor._inputs(TOOLS.parent.resolve())

    def stage(label: str, index: int = 0) -> roster_stops.State:
        return roster_stops.read([row["capture"] for row in capture["authority_stops"]
                                  if row["stage"] == label][index], schedule.words)

    first, after = stage("dispatch"), stage("dispatch", 3)
    interrupt, saved = stage("interrupt"), stage("saved")
    frame = schedule.symbols["saved_clear"]
    _refuse(partial(schedule.check, replace(interrupt, pc=interrupt.pc + 4), None), "stopped PC")
    _refuse(partial(schedule.check, _change(interrupt, 36, schedule.entry), None), "interrupted supervisor PCC")
    _refuse(partial(schedule.check, replace(interrupt, tagged=interrupt.tagged | {frame: schedule.entry}), None),
            "occupied save frame")
    _refuse(partial(schedule.check, saved, stage("interrupt", 1)), "missing interrupted state")
    changed = saved.tagged.copy()
    del changed[frame + 8 * 32]
    for mutation in (replace(saved, tagged=changed), _change(saved, 36, schedule.entry),
                     _change(saved, 1, schedule.old), replace(saved, tagged=saved.tagged | {frame: schedule.old})):
        _refuse(partial(schedule.check, mutation, interrupt), "incorrect saved frame")
    _refuse(partial(schedule.check, _change(stage("filtered"), 16, schedule.old), None), "wrong reload result")
    _refuse(partial(schedule.check, _change(stage("cleared"), 17, schedule.old), None), "wrong resident old")
    _refuse(partial(schedule.check, _change(stage("clear"), 36, schedule.entry), None), "retired frame")
    _refuse(partial(schedule.check, replace(after, bitmap=first.bitmap), None), "revocation state")

    for dispatch in (first, after):
        stack = policy.allowed["c2"].bounds[0]
        alias = _change(dispatch, 5, schedule.old)
        _refuse(partial(schedule.check, alias, None), "wrong supervisor grant")
        _refuse(partial(policy.walk, alias, False), "excess supervisor authority")
        spill = replace(dispatch, tagged=dispatch.tagged | {stack: schedule.old})
        _refuse(partial(schedule.check, spill, None), "tagged supervisor stack")
        if dispatch is first:
            _refuse(partial(policy.walk, spill, False), f"('c2', {stack})")
        else:
            filtered = policy.walk(spill, False)
            ensure(filtered["tagged_granules"] == 1 and filtered["paths"] == policy.walk(after, False)["paths"],
                   "revoked load changed authority")
        # Replace the compressed global read permission with global read-write.
        widened = _change(dispatch, 10, schedule.grants["c10"] ^ ((17 ^ 18) << 59))
        _refuse(partial(policy.walk, widened, False), "unknown or ambiguous")
        _refuse(partial(policy.walk, _change(dispatch, 32, schedule.grants["c12"]), False), "unexpected supervisor PCC")
        _refuse(partial(policy.walk, _change(dispatch, 1, schedule.grants["mepcc"]), False), "unknown or ambiguous")


def _lifetime() -> None:
    schedule, policy, capture, _ = supervisor._inputs(TOOLS.parent.resolve())
    states = [roster_stops.read(row["capture"], schedule.words) for row in capture["authority_stops"]]
    indices = {stop.label: i for i, stop in enumerate(schedule.stops.values())}
    dispatch = states[indices["dispatch"]]
    regs = list(dispatch.registers)
    regs[13] = (0, 2)
    _refuse(partial(schedule.check, replace(dispatch, registers=tuple(regs)), None), "wrong supervisor grant")

    def check(label: str, changed: roster_stops.State, reason: str) -> None:
        altered = states.copy()
        altered[indices[label]] = changed
        _refuse(partial(supervisor._contexts, schedule, altered, policy.storage_handler), reason)

    slot = schedule.symbols["saved_clear"] + 8 * 32
    before, cleared = (states[indices[label]] for label in ("fresh", "clear"))
    old = before.tagged.copy()
    del old[slot]
    check("fresh", replace(before, tagged=old), "saved_clear")
    check("clear", replace(cleared, tagged=cleared.tagged | {slot: before.tagged[slot]}), "saved_clear")
    for label in ("storage", "copy"):
        transfer = states[indices[label]]
        stack = policy.allowed["c2"].bounds
        address = next(a for a in transfer.tagged if stack[0] <= a < stack[1])
        check(label, replace(transfer, tagged=transfer.tagged | {address: schedule.old}), "supervisor_stack")
        check(label, _change(transfer, 34, schedule.entry), "MTCC")
        check(label, _change(transfer, 36, schedule.entry), "MEPCC")


def cases() -> list[Case]:
    return [Case("the signed replay covers each supervisor dispatch, interruption and save", _walks),
            Case("retained copies distinguish revoked loads, live aliases and misplaced grants", _controls),
            Case("tagged frames and spills persist until their observed clears", _lifetime)]
