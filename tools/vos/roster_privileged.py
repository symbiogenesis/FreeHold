# SPDX-License-Identifier: Apache-2.0
"""Check [privileged stopped paths](../../docs/assurance/proof-reuse/hardware.md#reachability-at-privileged-stops)
in the same signed scalar replay as the supervisor walk.
"""

from dataclasses import asdict, replace
from itertools import pairwise
from typing import TYPE_CHECKING, Any, Final

from vos import capability_reachability as reach
from vos import holdfast_packet_caller as packing
from vos import kernel_restore, lifecycle_target, roster_grants, roster_holders

if TYPE_CHECKING:
    from vos import roster_stops

# Low bit first in [the expanded mask](../../model/model/core/cap_common.sail#perms_expand).
_RIGHTS: Final = ("global", "read", "write", "load-capability", "store-capability",
                  "store-local-capability", "load-global", "load-mutable", "execute",
                  "seal", "unseal", "access-system-registers")
_CURSOR: Final = (1 << 36) - 1
_WHOLE: Final = (0, 1 << 36)
_ROOT: Final = 25 << 59
_EFFECT_BYTES: Final = 8192
_REGISTERS: Final = (*(f"c{i}" for i in range(32)), "pcc", "next_pcc", "mtcc", "mtdc", "mepcc")


def permissions(mask: int) -> tuple[str, ...]:
    return tuple(sorted(name for i, name in enumerate(_RIGHTS) if mask & (1 << i)))


def revoked(state: roster_stops.State, region: int, base: int) -> bool:
    index = (base - region) // reach.GRANULE
    return (0 <= index < len(state.bitmap) * 64
            and bool(state.bitmap[index // 64] & (1 << (index % 64))))


def _via(memory: reach.Memory, reached: tuple[reach.Reachable, ...], address: int) -> reach.Path:
    # Preserve the witness through this slot even when a register already
    # holds the identical value and wins the ordinary shortest-path test.
    for parent in reached:
        if memory.edges(parent.capability).get(address) == memory.cells[address]:
            return (*parent.path, address)
    raise ValueError(f"no unattenuated load path through {address:#x}")


def _fields(grants: dict[str, reach.Capability]) -> dict[int, tuple[str, reach.Capability]]:
    """Independent target ABI for the [resident assignments](../../components/storage/test/resident_pio_target.c)."""
    service, store, medium = (grants[name] for name in ("service", "store", "medium"))
    # [The target build](storage_resident_join.py#_compile) omits the host
    # [bus](../../components/storage/include/vos_storage_pio.h) and selects
    # [fixed persistence](../../components/storage/include/vos_resident_reads.h).
    # Both pointers and size_t are eight bytes. The device follows the
    # two-word fixture core, then the thirteen-word PIO binding.
    device = replace(service, cursor=service.cursor + 16)
    pio = replace(service, cursor=device.cursor + 32)
    fields = {
        # [Store prefix](../../components/storage/include/vos_storage_publish.h)
        store.cursor + 56: ("store.medium", medium),
        store.cursor + 64: ("store.crypto", service),
        store.cursor + 72: ("store.persistence", pio),
        # [Binding](../../components/storage/include/vos_storage_typed_pio.h)
        service.cursor: ("core.pair", grants["input"]),
        pio.cursor: ("pio.device", device),
        pio.cursor + 64: ("pio.bound_store", store),
    }
    # Each receipt has four pointers, the [typed key](../../components/storage/include/vos_typed_entry.h),
    # [identity](../../components/storage/include/vos_resident_reads.h),
    # length, checkpoint MAC and the aligned pin flag.
    stride = 4 * 8 + 48 + 80 + 8 + 32 + 8
    for i in range(2):
        base = pio.cursor + 13 * 8 + i * stride
        for j, (role, cap) in enumerate((("pio", pio), ("store", store), ("medium", medium), ("crypto", service))):
            fields[base + 8 * j] = (f"receipt[{i}].{role}", cap)
    return fields


def _retirement(schedule: roster_stops.Schedule, state: roster_stops.State, phase: str) -> None:
    """Reconstruct the tagged registers in the [retirement adapter](scalar_wiring.py#_Wiring.restart).

    The caller retains the lifecycle pointer in c15 and parent stack
    pointer in c30 at this compiled return site.
    """
    s = schedule.symbols
    fresh = phase in ("fresh", "clear", "cleared")
    private = s["kernel_private"]
    stack = state.tagged[private + 8]
    link = (schedule.handler & ~_CURSOR) | packing._BACKWARD | (s["lifecycle_bitmap_before_publish"] - 12)
    expected = {
        1: link, 2: stack, 15: _ROOT | s["lifecycle"], 18: _ROOT,
        20: state.tagged[private + 32], 21: _ROOT | s["fresh_roots" if fresh else "old_roots"],
        30: stack, 31: schedule.private,
    }
    if fresh:
        expected[16] = schedule.fresh
    if phase != "cleared":
        expected[17] = schedule.old
    if phase in ("clear", "cleared"):
        expected[20] = _ROOT | (s["restore_context"] + kernel_restore.CONTEXT_BYTES)
    for index, (tag, bits) in enumerate(state.registers[:32]):
        if (bits if tag else None) != expected.get(index):
            raise ValueError(f"wrong retirement register c{index} at {state.order}")


class Installation:
    """Recognize installed grants by exact encoding and range, including cursor updates."""

    def __init__(self, inventory: dict[str, Any], observations: list[dict[str, Any]],
                 region: int, storage_handler: int) -> None:
        self.region = region
        self.slots: dict[int, tuple[str, str]] = {
            row["address"]: (row["holder"], row["role"]) for row in inventory["installed_slots"]}
        self.changes: list[tuple[int, int, int | None]] = []
        for row in observations:
            if (address := row["address"]) is None or row["load_register"] is not None:
                continue
            if self.slots.get(address) != (row["holder"], row["role"]):
                raise ValueError("recorded store outside installed slots")
            self.changes.append((row["order"], address, None if row["clear"] else row["bits"]))
        if {a for _, a, _ in self.changes} != self.slots.keys():
            raise ValueError("missing installed slot history")
        for name, entry in inventory["observed_privileged_slots"].items():
            address = entry["address"]
            if address in self.slots:
                raise ValueError("duplicate privileged slot")
            self.slots[address] = ("privileged", name)
            self.changes.extend(((entry["store"], address, entry["bits"]), (entry["clear"], address, None)))
        self.changes.sort()

        self.shapes: dict[int, set[reach.Capability]] = {}
        self.banks: list[dict[str, reach.Capability]] = [{}, {}]

        def add(bits: int, base: int, size: int, mask: int, seal: str = "unsealed") -> reach.Capability:
            cap = reach.Capability((base, base + size), base, True, permissions(mask), seal)
            self.shapes.setdefault(bits & ~_CURSOR, set()).add(cap)
            return cap

        # [The development reset roots](../../model/model/postlude/step_ext.sail#ext_reset)
        # persist in privileged code. Return and entry sentries have distinct uses.
        self.stack_grants = {add(_ROOT, 0, _WHOLE[1], 0xff)}
        self.effect_grants: set[reach.Capability] = set()
        self.bindings: dict[str, int] = {}
        for seal, kind in ((0, "unsealed"), (packing._FORWARD, "entry"), (packing._BACKWARD, "return")):
            code = add(packing._DEVELOPMENT_PCC | seal, 0, _WHOLE[1], 0x9cb, kind)
            if kind == "return":
                self.stack_grants.add(code)
        switch = inventory["regions"][".storage.switch"]
        add(storage_handler, switch["address"], switch["bytes"], 0x9ca)
        for g in inventory["grants"]:
            issuer, role = g["issuer"], g["role"]
            if issuer == ".text.kernel":
                bits = roster_grants._packed(g, direct=role == "mtcc")
                if g["sealed"]:
                    add(bits, g["base"], g["bytes"], g["mask"], "entry")
                    bits ^= packing._FORWARD
                cap = add(bits, g["base"], g["bytes"], g["mask"])
                if role in ("private+8", "private+24", "private+32"):
                    self.stack_grants.add(cap)
                if role in ("private+24", "private+32", "init c17") or role.startswith(("old root ", "fresh root ")):
                    self.effect_grants.add(cap)
                    self.bindings[role] = bits
                if role in ("mtcc", "mepcc"):
                    link = add(bits | packing._BACKWARD, g["base"], g["bytes"], g["mask"], "return")
                    if role == "mtcc":
                        self.stack_grants.add(link)
            elif issuer == ".storage.switch" and role.startswith(("0 ", "1 ")):
                bank, name = role.split()
                self.banks[int(bank)][name] = add(roster_grants._packed(g), g["base"], g["bytes"], g["mask"])

    def decode(self, bits: int) -> reach.Capability:
        cursor = bits & _CURSOR
        candidates = [cap for cap in self.shapes.get(bits & ~_CURSOR, ())
                      if cap.bounds[0] <= cursor <= cap.bounds[1]]
        if len(candidates) != 1:
            raise ValueError(f"unknown or ambiguous privileged authority {bits:#x}")
        cap = candidates[0]
        if "execute" in cap.permissions and (cursor % 4 or cursor == cap.bounds[1]):
            raise ValueError(f"invalid privileged code cursor {cursor:#x}")
        return replace(cap, cursor=cursor)

    def check_slots(self, state: roster_stops.State) -> int:
        expected = dict[int, int | None].fromkeys(self.slots)
        for order, address, value in self.changes:
            if order >= state.order:
                break
            expected[address] = value
        for address, value in expected.items():
            if state.tagged.get(address) != value:
                holder, role = self.slots[address]
                raise ValueError(f"installed slot {holder} {role} at {address:#x} differs at {state.order}")
        return sum(v is not None for v in expected.values())

    def effects(self, schedule: roster_stops.Schedule, state: roster_stops.State,
                phase: str, holders: list[dict[str, Any]]) -> list[int]:
        """Check every tagged pointer in the [effects state](../../kernel/include/vos_effects.h)."""
        start = schedule.symbols["effects"]
        end = start + _EFFECT_BYTES
        actual = {a: bits for a, bits in state.tagged.items() if start <= a < end}
        expected: dict[int, int] = {}
        if phase not in ("reset", "kernel"):
            unit = start + roster_holders._HEADER
            # [Unit two](../../components/supervisor/test/context_join.c) owns the byte span.
            # The bitmap and clock follow the three units, root and mask arrays.
            owned = unit + 2 * roster_holders._UNIT_BYTES + 32
            bitmap = unit + roster_holders._UNITS * (roster_holders._UNIT_BYTES + 16)
            expected = {owned: self.bindings["init c17"], bitmap: self.bindings["private+32"],
                        bitmap + 8: self.bindings["private+24"]}
            for row in holders:
                for address in row["tagged_ram"]:
                    if start <= address < end:
                        expected[address] = self.bindings[f"{row['generation']} root {row['index']}"]
        if actual != expected:
            raise ValueError(f"wrong tagged effects at {state.order}")
        return sorted(actual)

    def transitions(self, schedule: roster_stops.Schedule, states: list[roster_stops.State]) -> list[dict[str, Any]]:
        """Check tag preservation at pairs of stops with independent write boundaries."""
        s = schedule.symbols
        stack = s["supervisor_stack"]
        kernel = range(s["kernel_stack"], s["kernel_stack"] + lifecycle_target.STACK)
        effects = range(s["effects"], s["effects"] + _EFFECT_BYTES)
        frames = {s[name] + offset for name in ("saved_clear", "restore_context")
                  for offset in range(0, kernel_restore.CONTEXT_BYTES, reach.GRANULE)}
        rows = []
        for first, second in pairwise(states):
            before, after = first.tagged, second.tagged
            changed = {a for a in before.keys() | after.keys() if before.get(a) != after.get(a)}
            pair = schedule.stops[first.order].label, schedule.stops[second.order].label
            match pair:
                case ("reset", "kernel"):
                    wrong = changed
                case ("kernel" | "saved" | "cleared", "dispatch"):
                    wrong = {a for a in changed - frames - self.slots.keys()
                             if a not in kernel and a not in effects and not stack <= a < stack + lifecycle_target.STACK}
                case ("dispatch", "interrupt"):
                    wrong = {a for a in changed if not stack <= a < stack + lifecycle_target.STACK}
                case ("interrupt", "saved"):
                    wrong = {a for a in changed if not s["saved_clear"] <= a < s["saved_clear"] + kernel_restore.CONTEXT_BYTES}
                case ("saved", "publication"):
                    wrong = {a for a in changed if a not in kernel}
                case ("saved", "storage"):
                    wrong = {a for a in changed if a not in kernel and a not in self.slots}
                case ("publication", "filtered") | ("filtered", "fresh") | ("clear", "cleared"):
                    wrong = changed
                case ("fresh", "clear"):
                    wrong = (changed - frames) | (frames & after.keys())
                case ("storage", "copy"):
                    wrong = {a for a in changed if not any(
                        cap.bounds[0] <= a < cap.bounds[1] for bank in self.banks for cap in bank.values())}
                case _:
                    raise ValueError(f"unknown privileged transition {pair}")
            if wrong:
                raise ValueError(f"unexpected tagged word at {min(wrong):#x} across {pair[0]} to {pair[1]}")
            rows.append({"before": first.order, "after": second.order, "stages": pair, "changed": len(changed)})
        return rows

    def _bank(self, index: int, memory: reach.Memory, reached: tuple[reach.Reachable, ...]) -> dict[str, Any]:
        """Project a service reference still held in the bank's own data."""
        grants = self.banks[index]
        expected = {name: grants[name] for name in ("service", "store", "medium", "input")}
        slots = {a: cap for a, cap in memory.cells.items() if any(
            area.bounds[0] <= a < area.bounds[1] for area in grants.values())}
        fields = _fields(grants)
        for address, (name, required) in fields.items():
            if slots.get(address) != required:
                raise ValueError(f"wrong bank {index} {name} through {address:#x}")
        if extra := slots.keys() - fields.keys():
            raise ValueError(f"extra bank {index} authority through {min(extra):#x}")
        origin, = [a for a, (role, _) in fields.items() if role == "store.crypto"]
        path = _via(memory, reached, origin)
        walk = reach._walk({"service": slots[origin]}, memory)
        paths = {row.capability: row.path for row in walk}
        if not set(expected.values()) <= paths.keys():
            raise ValueError(f"incomplete bank {index} service closure")
        return {"bank": index, "fields": {role: {"address": a, "cursor": slots[a].cursor}
                                          for a, (role, _) in fields.items()}, "reference_path": path,
                "grants": {role: {"capability": asdict(cap), "path": paths[cap]}
                           for role, cap in expected.items()}}

    def _memory(self, schedule: roster_stops.Schedule, state: roster_stops.State, phase: str) -> reach.Memory:
        cells = {a: self.decode(bits) for a, bits in state.tagged.items()}
        s = schedule.symbols
        frames = [(s["saved_clear"], kernel_restore.CONTEXT_BYTES),
                  (s["supervisor_stack"], lifecycle_target.STACK)]
        stack = s["kernel_stack"]
        for address, cap in cells.items():
            if address in self.slots:
                continue
            if stack <= address < stack + lifecycle_target.STACK:
                if replace(cap, cursor=cap.bounds[0]) in self.stack_grants:
                    continue
            elif any(start <= address < start + size for start, size in frames):
                # Earlier supervisor walks and context checks compare these
                # slots to the interrupted principal, including any spills.
                if cap.bounds != _WHOLE and "access-system-registers" not in cap.permissions:
                    continue
            elif s["effects"] <= address < s["effects"] + _EFFECT_BYTES:
                if cap in self.effect_grants:
                    continue
            elif phase == "copy" and any(g.bounds[0] <= address < g.bounds[1]
                                          for bank in self.banks for g in bank.values()):
                continue
            raise ValueError(f"undeclared privileged spill at {address:#x} at {state.order}")
        bases = {cap.bounds[0] & -reach.GRANULE for cap in cells.values()}
        bits = {base: revoked(state, self.region, base) for base in bases}
        # The sparse tag census proves every omitted RAM granule has
        # a clear tag. These gaps and MMIO alike supply no load edges.
        # Use the walker's opaque intervals without materializing RAM.
        gaps = []
        start = 0
        for address in sorted(cells):
            if start < address:
                gaps.append((start, address))
            start = address + reach.GRANULE
        if start < _WHOLE[1]:
            gaps.append((start, _WHOLE[1]))
        return reach.Memory(cells, tuple(gaps), bits)

    def _walk(self, schedule: roster_stops.Schedule, state: roster_stops.State, phase: str,
              holders: list[dict[str, Any]], grants: list[dict[str, Any]]) -> dict[str, Any]:
        roots = {}
        types = {}
        for name, (tag, bits) in zip(_REGISTERS, state.registers, strict=True):
            if phase == "reset" and name in ("c2", "c3"):
                # [Reset type roots](../../model/model/postlude/step_ext.sail#ext_reset)
                # authorize object type names. Neither can load a capability.
                seal = name == "c2"
                if not tag or bits != packing._data_capability(0, 13, 30 if seal else 31):
                    raise ValueError(f"wrong type root {name}")
                cap = reach.Capability((0, 13), 0, True, ("global", "seal" if seal else "unseal"), "unsealed")
                roots[name] = cap
                types[name] = asdict(cap)
            elif tag:
                roots[name] = self.decode(bits)
        # The emulator's next PCC is a shadow of PCC at these boundaries,
        # never an independent root that software can use.
        pcc = roots.get("pcc")
        if (pcc is None or pcc != roots.pop("next_pcc", None)
                or pcc.seal_state != "unsealed" or "access-system-registers" not in pcc.permissions
                or "execute" not in pcc.permissions):
            raise ValueError(f"expected privileged PC at {state.order}")
        memory = self._memory(schedule, state, phase)
        reached = reach._walk(roots, memory)
        paths = {row.capability: row.path for row in reached}
        # Every nonrevoked tag must be loadable without attenuation through
        # the data root. This includes all aliases and opaque sentries.
        if any(cap not in paths for cap in memory.cells.values() if not memory.revoked(cap)):
            raise ValueError(f"missing loadable authority at {state.order}")
        broad = tuple(row for row in reached if row.capability.bounds == _WHOLE)
        writable = self.decode(_ROOT)
        aliases = [name for name, cap in roots.items() if cap.bounds == _WHOLE and "write" in cap.permissions]
        if writable not in paths:
            raise ValueError(f"wrong development data roots at {state.order}")
        if phase in ("interrupt", "saved"):
            base = "mtdc" if phase == "interrupt" else "c31"
            if aliases or paths[writable] != (base, schedule.symbols["kernel_private"]):
                raise ValueError(f"wrong trap path to data root at {state.order}")
        elif phase in ("reset", "kernel", "storage", "copy"):
            if aliases != ["c1"]:
                raise ValueError(f"wrong development data roots at {state.order}")
        else:
            _retirement(schedule, state, phase)

        targets = []
        for grant, holder in zip(grants, holders, strict=True):
            cap = self.decode(grant["bits"])
            if (cap in paths) != bool(holder["loadable_ram"] or holder["tagged_registers"]):
                raise ValueError(f"exact grant path disagrees with holders at {state.order}")
            # The wider reset grants span all the fixed target ranges.
            wider = reach._Authority(broad, (), reach.PERMISSIONS).witnesses(cap.bounds)
            if not {"read", "write"} <= wider.keys():
                raise ValueError(f"missing wider authority at {state.order}")
            targets.append({"generation": grant["generation"], "index": grant["index"],
                            "bounds": cap.bounds, "exact": paths.get(cap),
                            "wider": {p: w.path for p, w in sorted(wider.items())}})

        frames = {}
        for name, kind in (("saved_clear", "unsealed"), ("restore_context", "entry")):
            slot = schedule.symbols[name] + kernel_restore.ENTRY_OFFSET
            if (entry := memory.cells.get(slot)) is not None:
                if (entry.seal_state != kind or "execute" not in entry.permissions
                        or entry.bounds != self.decode(schedule.entry).bounds):
                    raise ValueError(f"wrong {name} PC at {state.order}")
                frames[name] = {"path": _via(memory, reached, slot), "pc": entry.cursor, "seal": kind}
        return {"order": state.order, "stage": phase, "registers": sorted(roots), "reachable": len(paths),
                "type_roots": types, "data_root_path": paths[writable], "data_root_registers": aliases,
                "data_root_slots": sorted(a for a, cap in memory.cells.items()
                                          if cap.bounds == _WHOLE and "write" in cap.permissions),
                "filtered_slots": sorted(a for a, cap in memory.cells.items() if memory.revoked(cap)),
                "targets": targets, "supervisor_frames": frames, "mepcc": state.registers[36],
                "storage_banks": [self._bank(i, memory, reached) for i in range(2)] if phase == "copy" else []}

    def compare(self, schedule: roster_stops.Schedule, states: list[roster_stops.State],
                holders: dict[str, Any]) -> dict[str, Any]:
        """Consume the checked supervisor states, saves, context lifetimes and exact grant holders."""
        walks = []
        slots = []
        for (order, stop), state, row in zip(schedule.stops.items(), states, holders["stops"], strict=True):
            if order != state.order or order != row["order"] or stop.label != row["stage"]:
                raise ValueError("wrong privileged stop sequence")
            slots.append({"order": order, "tagged": self.check_slots(state),
                          "effects": self.effects(schedule, state, stop.label, row["holders"])})
            if stop.label != "dispatch":
                walks.append(self._walk(schedule, state, stop.label, row["holders"], holders["grants"]))
        return {"scope": "privileged hart and tagged RAM at retained stops, including the two switchers",
                "handoff_complete": False, "resumability_checked": False, "device_liveness_checked": False,
                "slots_per_stop": len(self.slots), "slot_checks": slots, "walks": walks,
                "transitions": self.transitions(schedule, states)}
