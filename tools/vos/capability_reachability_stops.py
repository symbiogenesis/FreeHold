# SPDX-License-Identifier: Apache-2.0
"""Replay the [supervisor authority walk](../../docs/assurance/proof-reuse/hardware.md#supervisor-authority-from-stopped-state)."""

from dataclasses import asdict, replace
from typing import TYPE_CHECKING, Any, Final

from vos import (
    boot_handoff,
    composer,
    composition_copy,
    dialect,
    jsonc,
    kernel_restore,
    lifecycle_target,
    receipts,
    roster_grants,
    roster_holders,
    roster_rebuild,
    roster_stops,
)
from vos import capability_reachability as reach
from vos import capability_reachability_retirement as retirement
from vos import holdfast_packet_caller as packing

if TYPE_CHECKING:
    from pathlib import Path

_CAPTURE: Final = "docs/implementation/retained-evidence/q49b-stops-20261231/stops.json"
_MANIFEST: Final = "2de1cfbfb45a01302140c8f4dd3508be3663d03c2618dcdb7dbb9e61eba5a666"
_EMPTY: Final = reach.Capability((0, 0), 0, False, (), "unsealed")
# Low bit first in [the expanded mask](../../model/model/core/cap_common.sail#perms_expand).
_RIGHTS: Final = ("global", "read", "write", "load-capability", "store-capability",
                  "store-local-capability", "load-global", "load-mutable", "execute",
                  "seal", "unseal", "access-system-registers")
_ROLES: Final = {"c2": 0xfe, "c10": 3, "c11": 3, "c12": 7, "mepcc": 0x1cb}
_CURSOR: Final = (1 << 36) - 1


class Supervisor:
    """Recognize exact issued objects with an in-bounds or one-past cursor."""

    def __init__(self, inventory: dict[str, Any], plane: dict[str, Any], storage_handler: int) -> None:
        self.storage_handler = storage_handler
        self.region = plane["interval_base"]
        self.allowed: dict[str, reach.Interval] = {}
        self.catalog: dict[tuple[int, int], reach.Capability] = {}
        for g in inventory["grants"]:
            role = g["role"]
            if g["issuer"] != ".text.kernel" or not (
                    role in _ROLES or role.startswith(("old root ", "fresh root "))):
                continue
            mask = _ROLES.get(role, 7)
            if g["mask"] != mask or g["sealed"] is not (role == "mepcc"):
                raise ValueError(f"unexpected {role} permission or seal")
            rights = tuple(sorted(name for i, name in enumerate(_RIGHTS) if mask & (1 << i)))
            bounds = (g["base"], g["base"] + g["bytes"])
            if role in _ROLES:
                self.allowed[role] = reach.Interval(bounds, rights)
            shape = roster_grants._packed(g) & ~_CURSOR
            if role == "mepcc":
                shape ^= packing._FORWARD
            cap = reach.Capability(bounds, g["cursor"], True, rights, "unsealed")
            self.catalog[shape, bounds[0]] = cap
            if role == "mepcc":
                self.catalog[shape | packing._BACKWARD, bounds[0]] = replace(cap, seal_state="sentry")
        if self.allowed.keys() != _ROLES.keys():
            raise ValueError("incomplete supervisor policy")

    def decode(self, word: int) -> reach.Capability:
        cursor = word & _CURSOR
        candidates = [cap for (shape, _), cap in self.catalog.items()
                      if word & ~_CURSOR == shape and cap.bounds[0] <= cursor <= cap.bounds[1]]
        if len(candidates) != 1:
            raise ValueError(f"unknown or ambiguous supervisor authority {word:#x}")
        return replace(candidates[0], cursor=cursor)

    def walk(self, state: roster_stops.State, interrupted: bool) -> dict[str, Any]:
        # Interrupt entry saves the outgoing PCC in MEPCC. The trap handler
        # has not yet exchanged c31 or used its privileged grants.
        regs = state.registers
        roots = {f"c{i}": self.decode(bits) for i, (tag, bits) in enumerate(regs[:32]) if tag}
        tag, word = regs[36 if interrupted else 32]
        pcc = self.decode(word)
        if (not tag or pcc.seal_state != "unsealed" or pcc.bounds != self.allowed["mepcc"].bounds
                or "execute" not in pcc.permissions or "access-system-registers" in pcc.permissions):
            raise ValueError("unexpected supervisor PCC")
        roots["pcc"] = pcc
        cells: dict[int, reach.Capability] = {}
        revoked: dict[int, bool] = {}
        for allowed in self.allowed.values():
            if "load-capability" not in allowed.permissions:
                continue
            for address in range(*allowed.bounds, reach.GRANULE):
                word = state.tagged.get(address)
                if word is None:
                    cells[address] = _EMPTY
                    continue
                child = self.decode(word)
                cells[address] = child
                base = child.bounds[0] & -reach.GRANULE
                index = (base - self.region) // reach.GRANULE
                revoked[base] = (0 <= index < len(state.bitmap) * 64
                                 and bool(state.bitmap[index // 64] & (1 << (index % 64))))
        reached = reach._walk(roots, reach.Memory(cells, (), revoked))
        observed, excess = reach._authority(reached, tuple(self.allowed.values()), rights=reach.PERMISSIONS)
        if excess:
            raise ValueError(f"excess supervisor authority at {state.order}: {excess[0]}")
        for role in ("c10", "c11"):
            bounds = self.allowed[role].bounds
            if any(reach._overlaps(row.bounds, bounds) and reach.STORES.intersection(row.permissions)
                   for row in observed):
                raise ValueError(f"supervisor has write authority over {role}")
        return {"order": state.order, "phase": "interrupt" if interrupted else "dispatch",
                "rights": [asdict(row) for row in observed], "paths": [asdict(row) for row in reached],
                "tagged_granules": sum(c.tag for c in cells.values())}


def _inputs(root: Path) -> tuple[roster_stops.Schedule, Supervisor, dict[str, Any], dict[str, Any]]:
    inputs: dict[Path, bytes] = {}
    replay = roster_rebuild._replay(root, inputs)
    lifecycle = roster_grants._lifecycle(root, replay)
    inventory = roster_grants._inventory(root, inputs, replay, lifecycle)
    plan = roster_grants._plan(replay.report, inventory, lifecycle.symbols)
    prior = retirement.read_grants(root, inputs, replay, plan)
    capture, source = composition_copy._retained_report(root, inputs, _CAPTURE, _MANIFEST)
    if (capture["htif_exit"] != 0 or any(capture[key] != prior[key] for key in
            ("boot", "payload_sha256", "configuration_sha256", "observations_sha256", "retirement",
             "capture_manifest_sha256", "target_manifest_sha256"))):
        raise ValueError("scalar stop evidence differs from the retained grant replay")
    profile = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if (not isinstance(profile, dict) or not isinstance(platform := profile["platform"], dict)
            or not isinstance(plane := platform["revocation"], dict)):
        raise TypeError("missing revocation configuration")
    platform["instructions_per_tick"] = 1
    if receipts.digest_bytes(composer.canonical_bytes(profile)) != capture["configuration_sha256"]:
        raise ValueError("scalar stop profile changed")
    schedule = roster_stops.Schedule(replay.report, lifecycle, prior["observations"], plane)
    # [The installed storage vector](roster_wiring.py#storage_sites) begins with
    # the unique instruction selecting the trap failure code.
    switch, = [s for s in replay.layout.sections if s.name == ".storage.switch"]
    failure = dialect.encode("addiw", [10, 0, 111], 0).to_bytes(4, "little")
    vector, = [switch.addr + i for i in range(0, len(switch.data), 4) if switch.data[i:i + 4] == failure]
    handler = roster_grants._packed({"base": switch.addr, "bytes": len(switch.data), "cursor": vector,
                                     "mask": 0x9ca, "sealed": False}, direct=True)
    policy = Supervisor(inventory, plane, handler)
    composition_copy._stable(inputs)
    return schedule, policy, capture, source


def _contexts(schedule: roster_stops.Schedule, states: list[roster_stops.State],
              storage_handler: int) -> list[dict[str, Any]]:
    """Check the [tag lifetimes](../../docs/assurance/proof-reuse/hardware.md#supervisor-state-at-privileged-transfers)
    after each state's local grant checks.
    """
    regions = {"saved_clear": kernel_restore.CONTEXT_BYTES, "restore_context": kernel_restore.CONTEXT_BYTES,
               "supervisor_stack": lifecycle_target.STACK}
    expected: dict[str, dict[int, int]] = {name: {} for name in regions}
    entry: roster_stops.Word = (0, 0)
    rows = []
    for (order, stop), state in zip(schedule.stops.items(), states, strict=True):
        if order != state.order:
            raise ValueError("wrong context stop order")
        phase = stop.label
        for name, size in regions.items():
            start = schedule.symbols[name]
            words = {a: w for a, w in state.tagged.items() if start <= a < start + size}
            if phase == "dispatch" or (phase == "interrupt" and name == "supervisor_stack") or (
                    phase == "saved" and name == "saved_clear"):
                expected[name] = words
            elif phase == "clear" and name != "supervisor_stack":
                expected[name] = {}
            if words != expected[name]:
                raise ValueError(f"unexpected change to {name} at {order}")
        if phase in ("dispatch", "interrupt"):
            entry = state.registers[36]
        elif phase in ("clear", "copy"):
            entry = (0, 0)
        if phase not in ("reset", "kernel") and state.registers[36] != entry:
            raise ValueError(f"unexpected MEPCC at {order}")
        if phase in ("storage", "copy"):
            handler = schedule.handler if phase == "storage" else storage_handler
            if state.registers[34] != (1, handler):
                raise ValueError(f"unexpected MTCC at {order}")
        row: dict[str, Any] = {"order": order, "stage": phase, "mepcc": state.registers[36],
                               "tagged": {k: len(v) for k, v in expected.items()}}
        if phase in ("storage", "copy"):
            row["remaining"] = {k: sorted(v.items()) for k, v in expected.items()}
        rows.append(row)
    return rows


def retained(root: Path) -> dict[str, Any]:
    schedule, policy, capture, source = _inputs(root)
    previous = None
    walks = []
    states = []
    for (order, stop), row in zip(schedule.stops.items(), capture["authority_stops"], strict=True):
        state = roster_stops.read(row["capture"], schedule.words)
        if (state.order != order or row["order"] != order or row["pc"] != state.pc
                or row["stage"] != stop.label or row["tagged_words"] != len(state.tagged)):
            raise ValueError("inconsistent stopped state")
        schedule.check(state, previous)
        states.append(state)
        if stop.label in ("dispatch", "interrupt"):
            walks.append(policy.walk(state, stop.label == "interrupt"))
        previous = state if stop.label == "interrupt" else None
    return {"scope": "supervisor grants at dispatch and timer interruption on the signed development image",
            "complete_authority": False, "current_execution": False, "source": source,
            "image_sha256": capture["boot"]["image_sha256"], "trace_digest": capture["boot"]["trace_digest"],
            "simulator_sha256": capture["simulator_sha256"], "policy": {k: asdict(v) for k, v in policy.allowed.items()},
            "contexts": _contexts(schedule, states, policy.storage_handler),
            "holders": roster_holders.compare(schedule, states), "walks": walks}
