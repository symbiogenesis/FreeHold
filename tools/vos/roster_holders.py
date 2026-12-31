# SPDX-License-Identifier: Apache-2.0
"""Reverse lookup for [exact issued grants](../../docs/implementation/contracts/roster-holders.md)."""

from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Final

from vos import holdfast_packet_caller, lifecycle_target

if TYPE_CHECKING:
    from vos import roster_stops

# Fixed target ABI for the [effects state](../../kernel/include/vos_effects.h).
# The [supervisor records](../../components/supervisor/include/vos_supervisor.h)
# occupy 320 and 72 bytes. Each unit starts with 128 bytes through the
# aligned private buffer, then its saved context, frames and grant array.
_UNITS: Final = 3
_HEADER: Final = 320 + 72
_UNIT_GRANTS: Final = 128 + (33 + 2 * 32) * 8
_UNIT_BYTES: Final = _UNIT_GRANTS + 16 * 8
_GENERATION: Final = ("dispatch", "interrupt", "saved") * 3
_STAGES: Final = ("reset", "kernel", *_GENERATION, "publication", "filtered", "fresh", "clear", "cleared",
                  *_GENERATION, "storage", "copy")


@dataclass(frozen=True)
class Grant:
    generation: str
    index: int
    base: int
    bits: int
    slot: int
    bitmap_mask: int


def _issued(schedule: roster_stops.Schedule) -> list[Grant]:
    """Check target, cursor, exact bounds and global read/write permissions together."""
    first = schedule.mask & -schedule.mask
    start = schedule.symbols["grant_slots"]
    if (lifecycle_target.GRANTS_PER_GENERATION != _UNITS or start % 64 or first <= 0
            or first * 7 != schedule.mask or first << 5 >= 1 << 64 or not 0 <= schedule.word < schedule.words):
        raise ValueError("unexpected issued grant geometry")
    grants = []
    for generation in ("old", "fresh"):
        for index in range(_UNITS):
            base = start + 8 * len(grants)
            bits = holdfast_packet_caller._data_capability(base, 8, 18)
            slot = schedule.symbols[generation + "_roots"] + 8 * index
            grants.append(Grant(generation, index, base, bits, slot, first << len(grants)))
    if (len(schedule.roots) != len(grants) or schedule.roots != {g.slot: g.bits for g in grants}
            or (schedule.old, schedule.fresh) != (grants[0].bits, grants[_UNITS].bits)):
        raise ValueError("issued root encoding or slot differs")
    return grants


def _expected(schedule: roster_stops.Schedule, grant: Grant, stage: str,
              dispatches: int) -> tuple[list[int], list[int], list[int]]:
    """Predict holders from dispatch progress and installed code, independently of observed tags."""
    slots: list[int] = []
    registers: list[int] = []
    data: list[int] = []
    if dispatches:
        slots.append(grant.slot)
        generation = "old" if dispatches <= 3 else "fresh"
        if grant.generation == generation:
            effects = schedule.symbols["effects"]
            slots.append(effects + _HEADER + _UNITS * _UNIT_BYTES + 8 * grant.index)
            if grant.index == 0 and dispatches in (3, 6):
                slots.append(effects + _HEADER + _UNIT_BYTES + _UNIT_GRANTS)
    if grant.index == 0:
        if grant.generation == "old":
            if stage in ("publication", "filtered", "fresh", "clear"):
                registers.append(17)
            if stage == "filtered":
                data.append(16)
        elif stage in ("fresh", "clear", "cleared"):
            registers.append(16)
    return sorted(slots), registers, data


def compare(schedule: roster_stops.Schedule, states: list[roster_stops.State]) -> dict[str, Any]:
    """Check the complete validated stop sequence and partition exact matches by load eligibility."""
    if ([s.order for s in states] != sorted(schedule.stops)
            or tuple(schedule.stops[s.order].label for s in states) != _STAGES):
        raise ValueError("incomplete or unordered holder stops")
    grants = _issued(schedule)
    rows = []
    dispatches = 0
    tagged = loadable = resident = 0
    for state in states:
        stop = schedule.stops[state.order]
        if (state.pc != stop.pc or len(state.registers) != 37 or len(state.bitmap) != schedule.words
                or (stop.label == "publication") != (state.order == schedule.publication)):
            raise ValueError(f"incomplete holder state at {state.order}")
        if stop.label == "dispatch":
            dispatches += 1
            if (dispatches > 3) != (state.order > schedule.retire):
                raise ValueError("wrong dispatch generation")
        holders = []
        for grant in grants:
            ram = sorted(addr for addr, bits in state.tagged.items() if bits == grant.bits)
            regs = [i for i, word in enumerate(state.registers) if word == (1, grant.bits)]
            data = [i for i, word in enumerate(state.registers) if word == (0, grant.bits)]
            if (ram, regs, data) != _expected(schedule, grant, stop.label, dispatches):
                raise ValueError(f"wrong holders of {grant.generation} root {grant.index} at {state.order}: "
                                 f"RAM {ram}, tagged registers {regs}, untagged registers {data}")
            # [Revocation](../../model/model/core/revocation.sail#revocation_revoked)
            # indexes the loaded base. All RAM aliases share one bit.
            revoked = bool(state.bitmap[schedule.word] & grant.bitmap_mask)
            if revoked != (grant.generation == "old" and state.order > schedule.publication):
                raise ValueError(f"wrong revocation of {grant.generation} root {grant.index} at {state.order}")
            passing = [] if revoked else ram
            tagged += len(ram)
            loadable += len(passing)
            resident += len(regs)
            holders.append({"generation": grant.generation, "index": grant.index, "revoked": revoked,
                            "tagged_ram": ram, "loadable_ram": passing, "filtered_ram": ram if revoked else [],
                            "tagged_registers": regs, "untagged_registers": data})
        rows.append({"order": state.order, "stage": stop.label, "holders": holders})
    return {"scope": "exact issued words at scalar stops, load eligibility assumes sufficient reader permissions",
            "complete_authority": False, "handoff_complete": False, "bitmap_word": schedule.word,
            "grants": [asdict(g) for g in grants], "stops": rows, "tagged_ram_observations": tagged,
            "loadable_ram_observations": loadable, "filtered_ram_observations": tagged - loadable,
            "tagged_register_observations": resident}
