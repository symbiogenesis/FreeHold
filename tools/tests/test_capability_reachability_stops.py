# SPDX-License-Identifier: Apache-2.0
"""Check the [retained stops](../../docs/assurance/proof-reuse/hardware.md#supervisor-authority-from-stopped-state)."""

from dataclasses import replace
from functools import partial
from itertools import combinations, pairwise
from typing import TYPE_CHECKING, Any

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import capability_reachability_stops as supervisor
from vos import kernel_restore, lifecycle_target, roster_holders, roster_privileged, roster_stops

if TYPE_CHECKING:
    from vos import capability_reachability as reach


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
    _privileged(result["privileged"], contexts)


def _privileged(report: dict[str, Any], contexts: list[dict[str, Any]]) -> None:
    ensure(report["handoff_complete"] is False and report["resumability_checked"] is False
           and report["device_liveness_checked"] is False, "unobserved handoff claim")
    checks, walks = report["slot_checks"], report["walks"]
    ensure(report["slots_per_stop"] == 59 and [row["order"] for row in checks] == [c["order"] for c in contexts]
           and [row["tagged"] for row in checks] == [0, 0, *([18] * 12), 13, 13, *([18] * 9), 16, 16],
           "installed grant coverage or cleanup changed")
    ensure([w["order"] for w in walks] == [c["order"] for c in contexts if c["stage"] != "dispatch"],
           "incorrect privileged boundaries")
    ensure([pair["changed"] for pair in report["transitions"]]
           == [0, 59, 25, 10, 55, 25, 10, 45, 23, 12, 13, 0, 0, 17, 0, 48, 23, 11, 40, 25, 10, 45, 23, 11, 4, 28],
           "changed stopped RAM population")
    ensure([len(row["effects"]) for row in checks] == [0, 0, *([6] * 6), *([7] * 8), *([6] * 6), *([7] * 5)],
           "wrong effects inventory")
    stages = {w["stage"]: w for w in walks}
    types = stages["reset"]["type_roots"]
    ensure(types["c2"]["permissions"] == ("global", "seal") and types["c3"]["permissions"] == ("global", "unseal")
           and all(t["bounds"] == (0, 13) for t in types.values()) and not any(w["type_roots"] for w in walks[1:]),
           "wrong lifetime or bounds for type roots")
    for row in walks:
        if row["stage"] in ("interrupt", "saved"):
            name = "mtdc" if row["stage"] == "interrupt" else "c31"
            ensure(row["data_root_path"] == (name, 0x80010000) and not row["data_root_registers"],
                   "lost kernel-private root path")
        for target in row["targets"]:
            ensure({"read", "write", "load-capability", "store-capability", "store-local-capability"}
                   <= target["wider"].keys() and not {"seal", "unseal"}.intersection(target["wider"]),
                   "wrong wider access")
    ensure(stages["clear"]["targets"][0]["exact"] == ("c17",)
           and stages["cleared"]["targets"][0]["exact"] is None
           and stages["cleared"]["targets"][3]["exact"] == ("c16",)
           and not stages["cleared"]["supervisor_frames"], "retirement lost register or frame distinction")
    for stage in ("storage", "copy"):
        row = stages[stage]
        frames = row["supervisor_frames"]
        ensure(row["data_root_path"] == ("c1",) and len(row["data_root_slots"]) == 6
               and len(row["filtered_slots"]) == 3 and row["mepcc"][0] == int(stage == "storage"),
               "changed privileged aliases or trap register")
        ensure(frames["saved_clear"] == {"path": ("c1", 0x80010180), "pc": 0x802201f0, "seal": "unsealed"}
               and frames["restore_context"] == {"path": ("c1", 0x80010300), "pc": 0x80220000, "seal": "entry"},
               "missing or confused saved continuation and fresh sentry")
        for index, row_target in enumerate(row["targets"]):
            ensure((row_target["exact"] is None) == (index < 3) and row_target["wider"]["write"] == ("c1",),
                   "a wider grant and an exact alias have different lifetimes")
    for i, bank in zip(range(2), stages["copy"]["storage_banks"], strict=True):
        base = 0x80700000 + i * 0x100000
        service = base + 0xc0000
        grants = bank["grants"]
        ensure(bank["bank"] == i and len(bank["fields"]) == 14 and bank["reference_path"] == ("c1", base + 64)
               and grants["input"]["capability"]["permissions"] == ("read",)
               and grants["input"]["path"] == ("service", service)
               and grants["store"]["path"] == ("service", service + 112)
               and grants["medium"]["path"] == ("service", service + 168), "wrong resident walk")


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
    _mutations(schedule, policy.privileged, states, indices)


def _mutations(schedule: roster_stops.Schedule, reader: roster_privileged.Installation,
               states: list[roster_stops.State], indices: dict[str, int]) -> None:
    holders = roster_holders.compare(schedule, states)
    for state, row in zip(states, holders["stops"], strict=True):
        # Require every occupied slot and every vacancy, even before first use.
        for address in reader.slots:
            ram = state.tagged.copy()
            if address in ram:
                del ram[address]
            else:
                ram[address] = schedule.entry
            _refuse(partial(reader.check_slots, replace(state, tagged=ram)), f"at {address:#x} differs")
        fields = reader.effects(schedule, state, row["stage"], row["holders"])
        spare = schedule.symbols["effects"]
        altered = [state.tagged | {spare: schedule.entry}]
        for field in fields:
            ram = state.tagged.copy()
            word = ram.pop(field)
            altered.extend((ram, ram | {spare: word}))
        for a, b in combinations(fields, 2):
            if state.tagged[a] != state.tagged[b]:
                altered.append(state.tagged | {a: state.tagged[b], b: state.tagged[a]})
        for ram in altered:
            _refuse(partial(reader.effects, schedule, replace(state, tagged=ram), row["stage"], row["holders"]),
                    "wrong tagged effects")
    # The stop is before the instruction at its order.
    first_order, first_slot, bits = reader.changes[0]
    ensure(bits is not None, "first operation must install a grant")
    kernel = states[indices["kernel"]]
    ensure(reader.check_slots(replace(kernel, order=first_order)) == 0, "premature visibility")
    _refuse(partial(reader.check_slots, replace(kernel, order=first_order + 1)), f"at {first_slot:#x}")

    for phase in ("publication", "filtered", "fresh", "clear", "cleared"):
        stopped = states[indices[phase]]
        for index, (tag, bits) in enumerate(stopped.registers[:32]):
            reason = f"wrong retirement register c{index} at"
            registers = list(stopped.registers)
            registers[index] = (1 - tag, bits)
            _refuse(partial(roster_privileged._retirement, schedule,
                            replace(stopped, registers=tuple(registers)), phase), reason)
            if tag:
                _refuse(partial(roster_privileged._retirement, schedule, _change(stopped, index, bits ^ 8), phase),
                        reason)

    # Outside a kernel call, the kernel stack must stay intact. Remove a spill,
    # duplicate it or move the same word without changing its multiplicity.
    start = schedule.symbols["kernel_stack"]
    for first, second in pairwise(states):
        pair, = reader.transitions(schedule, [first, second])
        extra = replace(second, tagged=second.tagged | {schedule.symbols["request"]: schedule.entry})
        _refuse(partial(reader.transitions, schedule, [first, extra]), "unexpected tagged word")
        if pair["stages"][1] in ("kernel", "dispatch", "publication", "storage"):
            continue
        spill = next(a for a in second.tagged if start <= a < start + lifecycle_target.STACK)
        missing = second.tagged.copy()
        word = missing.pop(spill)
        ensure(start not in second.tagged, "expected spare stack slot")
        for ram in (missing, missing | {start: word}, second.tagged | {start: word}):
            _refuse(partial(reader.transitions, schedule, [first, replace(second, tagged=ram)]),
                    "unexpected tagged word")

    def refuse(stage: str, changed: roster_stops.State, reason: str) -> None:
        row = holders["stops"][indices[stage]]
        _refuse(partial(reader._walk, schedule, changed, stage, row["holders"], holders["grants"]), reason)

    interrupt = states[indices["interrupt"]]
    changed = interrupt.tagged.copy()
    del changed[schedule.symbols["kernel_private"]]
    refuse("interrupt", replace(interrupt, tagged=changed), "development data roots")
    cleared = states[indices["cleared"]]
    refuse("cleared", replace(cleared, bitmap=kernel.bitmap), "exact grant path disagrees")
    final = states[-1]
    root = final.registers[1][1]
    for i in (2, 3):
        refuse("reset", _change(states[0], i, root), "wrong type root")
        refuse("copy", _change(final, i, states[0].registers[i][1]), "unknown or ambiguous privileged authority")
    refuse("copy", _change(final, 8, root), "development data roots")
    refuse("copy", _change(final, 32, schedule.entry), "expected privileged PC")
    saved = schedule.symbols["saved_clear"] + kernel_restore.ENTRY_OFFSET
    refuse("copy", replace(final, tagged=final.tagged | {saved: schedule.grants["mepcc"]}), "wrong saved_clear PC")
    for bits, reason in ((root, "undeclared privileged spill"), (0, "unknown or ambiguous privileged authority")):
        refuse("copy", replace(final, tagged=final.tagged | {schedule.symbols["request"]: bits}), reason)
    _banks(schedule, reader, final)


def _banks(schedule: roster_stops.Schedule, reader: roster_privileged.Installation, state: roster_stops.State) -> None:
    memory = reader._memory(schedule, state, "copy")
    for i, grants in enumerate(reader.banks):
        fields = roster_privileged._fields(grants)
        foreign = reader.banks[1 - i]["input"]

        def refuse(altered: dict[int, reach.Capability], reason: str, index: int = i) -> None:
            _refuse(partial(reader._bank, index, replace(memory, cells=altered), ()), reason)

        for address, (name, value) in fields.items():
            missing = memory.cells.copy()
            del missing[address]
            reason = f"wrong bank {i} {name} through {address:#x}"
            refuse(missing, reason)
            refuse(memory.cells | {address: replace(value, cursor=value.cursor + 1)}, reason)
            refuse(memory.cells | {address: foreign}, reason)
        # Exchanging distinct pointers preserves every grant in the union.
        for a, b in combinations(fields, 2):
            if memory.cells[a] != memory.cells[b]:
                refuse(memory.cells | {a: memory.cells[b], b: memory.cells[a]}, f"wrong bank {i}")
        for role in grants.values():
            spare = role.bounds[1] - 8
            ensure(spare not in memory.cells, "test slot already occupied")
            refuse(memory.cells | {spare: grants["service"]}, f"extra bank {i} authority through {spare:#x}")


def cases() -> list[Case]:
    return [Case("the signed replay covers supervisor dispatch, interruption, save and privileged access", _walks),
            Case("retained copies distinguish revoked loads, live aliases and misplaced grants", _controls),
            Case("installed slots, saved frames, spills and resident references must match the stopped grants", _lifetime)]
