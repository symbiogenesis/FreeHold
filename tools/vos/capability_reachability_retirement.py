# SPDX-License-Identifier: Apache-2.0
"""Project two kernel registers across the [installed retirement](../composer/README.md#observing-installed-grants-through-restart)."""

from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from vos import capability_reachability as reach
from vos import composer, composition_copy, receipts, roster_grants, roster_rebuild

if TYPE_CHECKING:
    from pathlib import Path


def _verify(replay: roster_rebuild.Replay, plan: list[roster_grants.Site],
            capture: dict[str, Any]) -> None:
    """Check the entire retained observation stream against the reconstructed installation."""
    rows = capture["observations"]
    report = replay.report
    if (capture["capture_manifest_sha256"] != roster_rebuild._CAPTURE_MANIFEST
            or capture["target_manifest_sha256"] != roster_rebuild._TARGET_MANIFEST
            or capture["boot"] != report["expected"] or capture["htif_exit"] != 0
            or capture["payload_sha256"] != receipts.digest_bytes(replay.payload)
            or capture["retirement"] != report["observations"]["lifecycle"]["retire_order"]
            or any(capture[key] != report[key] for key in
                   ("configuration_sha256", "simulator_build_sha256", "simulator_sha256"))
            or capture["observations_sha256"] != receipts.digest_bytes(composer.canonical_bytes(rows))):
        raise ValueError("retained grant observations differ from the signed replay")
    previous = -1
    for row, site in zip(rows, plan, strict=True):
        order = row["order"]
        if type(order) is not int or not site.after < order < site.before or order <= previous:
            raise ValueError(f"incorrect recorded grant window for {site.role}")
        if composer.canonical_bytes(row) != composer.canonical_bytes({**vars(site), "order": order}):
            raise ValueError(f"recorded grant differs at {site.pc:#x} for {site.holder} {site.role}")
        previous = order


def read_grants(root: Path, inputs: dict[Path, bytes], replay: roster_rebuild.Replay,
                plan: list[roster_grants.Site]) -> dict[str, Any]:
    capture, _ = composition_copy._retained_report(
        root, inputs, "docs/implementation/retained-evidence/m71-cleanup-grants-20261230/grants.json",
        "757188a36c7ed858d020d455deacf189b0bc1ce1bb16f0c75aa0f3402a9abe64")
    _verify(replay, plan, capture)
    return capture


def _project(capture: dict[str, Any], symbols: dict[str, int], facts: dict[str, bool]) -> dict[str, Any]:
    """Follow the [installed restart path](scalar_wiring.py#_Wiring.restart) between observed loads."""
    rows = [row for row in capture["observations"]
            if row["holder"] == "kernel" and row["load_register"] is not None]
    if ([(r["role"], r["load_register"], r["revoked"]) for r in rows]
            != [("old root 0", 17, False), ("old root 0", 16, True), ("fresh root 0", 16, False)]
            or rows[0]["address"] != rows[1]["address"] or rows[0]["address"] == rows[2]["address"]
            or rows[0]["bits"] != rows[1]["bits"]
            or not all(facts[key] is True for key in ("bitmap_and_fresh_roots", "resident_old_root_cleared"))):
        raise ValueError("incomplete old, filtered or fresh register observations")

    # [The slot ABI](roster_slots.py#resolve) fixes an eight-byte target at its
    # base. [Code 18](../../model/model/core/cap_common.sail#perms_expand)
    # carries global, read and write, so the walk cannot load further grants.
    rights = ("global", "read", "write")
    targets = {}
    for row in rows:
        base = row["bits"] & ((1 << 36) - 1)
        cap = reach.Capability((base, base + reach.GRANULE), base, True, rights, "unsealed")
        if row["bits"] != roster_grants._packed({"base": base, "bytes": reach.GRANULE, "cursor": base,
                                                 "mask": 7, "sealed": False}):
            raise ValueError("unexpected retirement grant encoding")
        targets[row["role"]] = cap
    old, fresh = targets["old root 0"], targets["fresh root 0"]
    if reach._overlaps(old.bounds, fresh.bounds):
        raise ValueError("old and fresh retirement targets overlap")
    registers: dict[str, reach.Capability] = {}
    prior: set[str] = set()
    stages = []

    def stage(name: str, pc: int, order: int | None, updated: str) -> None:
        current = reach._walk(registers, reach.Memory({}, (), {}))
        paths = {row.capability: row.path for row in current}
        held = {role: paths[cap] for role, cap in targets.items() if cap in paths}
        stages.append({"stage": name, "pc": pc, "order": order, "observed_register": updated,
                       "carried_registers": sorted(registers.keys() - {updated}), "held": held,
                       "lost": sorted(prior - held.keys()) if stages else None,
                       "gained": sorted(held.keys() - prior) if stages else None})
        prior.clear()
        prior.update(held)

    for label, row in zip(("before-publication", "old-reload", "fresh-load"), rows, strict=True):
        register = f"c{row['load_register']}"
        if row["revoked"]:
            registers.pop(register, None)
        else:
            registers[register] = targets[row["role"]]
        stage(label, row["pc"], row["order"], register)
    del registers["c17"]
    stage("resident-clear", symbols["lifecycle_resident_observation"], None, "c17")
    return {"targets": {role: asdict(cap) for role, cap in targets.items()},
            "loads": rows, "stages": stages}


def retained(root: Path) -> dict[str, Any]:
    inputs: dict[Path, bytes] = {}
    replay = roster_rebuild._replay(root, inputs)
    lifecycle = roster_grants._lifecycle(root, replay)
    inventory = roster_grants._inventory(root, inputs, replay, lifecycle)
    plan = roster_grants._plan(replay.report, inventory, lifecycle.symbols)
    capture = read_grants(root, inputs, replay, plan)
    result = _project(capture, lifecycle.symbols, replay.report["observations"]["lifecycle"]["facts"])
    composition_copy._stable(inputs)
    return {"scope": "retained kernel load results and register preservation along the installed restart path",
            "complete_authority": False, "current_execution": False,
            "image_sha256": capture["boot"]["image_sha256"], "trace_digest": capture["boot"]["trace_digest"],
            "payload_sha256": capture["payload_sha256"], "configuration_sha256": capture["configuration_sha256"],
            "observations_sha256": capture["observations_sha256"], "retirement": capture["retirement"], **result}
