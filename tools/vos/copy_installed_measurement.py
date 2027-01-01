# SPDX-License-Identifier: Apache-2.0
"""Read [one installed activity account](../../docs/implementation/contracts/roster-measurement.md#installed-development-activity)
from the verified development image and the retained producer observations.
"""

from itertools import pairwise
from pathlib import Path
from typing import Any

from vos import (
    composition_copy,
    copy_service,
    lifecycle_target,
    python_dependencies,
    ring,
    roster_copy,
    roster_rebuild,
    roster_wiring,
    storage_resident_join,
    supervisor_context,
)
from vos.receipts import digest_bytes, file_digests


def _lifecycle(report: dict[str, Any]) -> dict[str, Any]:
    """Join publications to their first replies and count idle refreshes separately."""
    observed = report["observations"]["lifecycle"]
    account = report["timer_account"]
    if account != lifecycle_target.longest_path(account["function_instruction_counts"]):
        raise ValueError("installed lifecycle timer account differs")
    release = [row["observed"] for row in observed["release_instants"]]
    work = observed["handler_steps_before_padding"]
    if (len(work) != len(release) or not 0 < min(work) <= max(work) <= account["longest_path_steps"]
            or len(observed["reaction_steps"]) != len(release) + 1
            or any(not 0 < value < lifecycle_target.SLOT for value in observed["reaction_steps"])):
        raise ValueError("incomplete lifecycle work account")
    acks = observed["acknowledgments"]
    samples = [item["words"][10] for item in acks]
    if (any(a >= b for a, b in pairwise(samples))
            or any(not due - account["padded_boundary_steps"] <= sample < due
                   for due, sample in zip(release, samples, strict=True))):
        raise ValueError("acknowledgment sample outside handler")
    rows = []
    for request in observed["requests"]:
        sequence, operation, epoch, members = request["words"][:4]
        replies = [ack for ack in acks if ack["words"][0] == sequence]
        reply = replies[0]
        words = reply["words"]
        if (words[5] != members or members != 7 or words[2] != operation
                or any(row["words"][:10] + row["words"][11:] != words[:10] + words[11:]
                       for row in replies[1:])):
            raise ValueError("mismatched lifecycle participants or acknowledgment refresh")
        if operation != supervisor_context.OPERATIONS.index("RETIRE"):
            continue
        if (not observed["facts"]["bitmap_and_fresh_roots"] or not reply["owned_zero"]
                or words[3] != epoch + 1 or words[6] or words[7]):
            raise ValueError("retirement lacks cleared state or next epoch")
        rows.append({"sequence": sequence, "members": members, "epoch": epoch, "next_epoch": words[3],
                     "request_order": request["order"], "retire_order": observed["retire_order"],
                     "ack_order": reply["order"], "ack_clock_sample": words[10], "refreshes": len(replies) - 1,
                     "request_to_retire_instructions": observed["retire_order"] - request["order"],
                     "retire_to_ack_instructions": reply["order"] - observed["retire_order"],
                     "owned_bytes_cleared": account["owned_bytes"]})
    if len(rows) != 1:
        raise ValueError("expected one installed retirement")
    return {"retirements": rows, "teardown_count": len(rows), "release_ticks": release, "handler_steps": work,
            "handler_margin_steps": account["longest_path_steps"] - max(work),
            "reaction_margin_steps": lifecycle_target.SLOT - max(observed["reaction_steps"]),
            "swept_bytes": None, "quarantine_peak_bytes": None, "reservation_verdict": "unmeasured"}


def _queue(observed: dict[str, Any], config: copy_service.Config, stack_bytes: int) -> dict[str, Any]:
    """Count public effects after the installed activation reader checked every address."""
    calls = observed["calls"]
    initial, submit, take = (call["public_effects"] for call in calls)
    base = initial[0][1]
    occupancy = []
    totals = {}
    head = tail = 0
    for call in calls:
        effects = call["public_effects"]
        counters = (call["capability_loads"], call["capability_stores"], call["stack_displacement_bytes"])
        if any(type(value) is not int or value < 0 for value in counters):
            raise ValueError("invalid copy call counter")
        if call["stack_displacement_bytes"] > stack_bytes:
            raise ValueError("copy displacement exceeds the installed service stack")
        totals[call["entry"]] = {"public_effects": len(effects),
                                 "public_read_bytes": sum(width for op, _, width, _ in effects if op == "R"),
                                 "public_write_bytes": sum(width for op, _, width, _ in effects if op == "W"),
                                 "capability_loads": call["capability_loads"],
                                 "capability_stores": call["capability_stores"],
                                 "stack_displacement_bytes": call["stack_displacement_bytes"]}
        for op, address, width, value in effects:
            if op == "W" and width == 1:
                if address == base:
                    head = value
                elif address == base + 1:
                    tail = value
        depth = (head - tail) % config.span
        if depth > config.capacity:
            raise ValueError("installed queue exceeds declared capacity")
        occupancy.append(depth)
    if (occupancy != [0, 1, 0] or submit[-1][3] != 0 or submit[1][3] != take[5][3]
            or submit[4][3] != take[3][3] or submit[6][3] != take[4][3]
            or take[-1][:3] != ["W", base + 1, 1] or take[-1][3] != head):
        raise ValueError("installed copy publication, wake decision or terminal differs")
    # One-based public effect positions across all three calls. No instruction
    # orders were captured for the individual stores.
    publication, = (i for i, effect in enumerate(submit, start=len(initial) + 1)
                    if effect[:3] == ["W", base, 1])
    return {"calls": totals, "queue_after_call": occupancy, "queue_high_water": max(occupancy),
            "publication_effect": publication, "wake_decision_effect": len(initial) + len(submit),
            "terminal_effect": len(initial) + len(submit) + len(take),
            "public_bytes_exclude": ["stack accesses", "ordinary reads of the first 40 ring bytes"],
            "service_stack_bytes": stack_bytes,
            "capacity": config.capacity, "generation": initial[3][3], "request": take[5][3],
            "payload_bytes": take[4][3], "delivered_byte": take[3][3], "wake_requested": bool(submit[-1][3]),
            "terminal_store": take[-1], "notification_count": None, "batch_size": None,
            "activation_cost": None, "charge_verdict": "unmeasured"}


def _traffic(observed: dict[str, Any]) -> dict[str, Any]:
    """Reconcile [resident windows](storage_resident_join.py#Observer) with the whole-stage call counters."""
    rounds = storage_resident_join._ROUNDS
    digest, binding = storage_resident_join._DIGEST, storage_resident_join._BIND
    windows = []
    digests = bindings = 0
    for row in observed["windows"]:
        slot, calls = row["slot"], row["calls"]
        lookups = rounds * (1 + 2 * slot)
        if (calls["vos_storage_typed_lookup"] != lookups or calls[digest] != 2 * lookups
                or calls["vos_resident_complete"] != 4 * rounds or calls["vos_resident_begin"] != (slot + 1) * rounds
                or calls["vos_storage_typed_verify_resident_pio"] != (slot + 1) * rounds
                or calls["vos_storage_typed_verify_retained_pio"] != (slot + 1) * rounds
                or calls[binding] <= 0 or row["payload_bytes"] != (39 + 38 * slot) * rounds):
            raise ValueError("resident window differs from the measured read workload")
        digests += calls[digest]
        bindings += calls[binding]
        windows.append({**row, "instructions": row["close_order"] - row["open_order"]})
    if digests > observed["live_digests"] or bindings > observed["live_domain_queries"]:
        raise ValueError("protected calls in resident windows exceed stage totals")
    return {"resident_windows": windows, "window_payload_bytes": sum(w["payload_bytes"] for w in windows),
            "window_digests": digests, "window_domain_queries": bindings,
            "other_digests": observed["live_digests"] - digests,
            "other_domain_queries": observed["live_domain_queries"] - bindings}


def _measure(replay: roster_rebuild.Replay, config: copy_service.Config) -> dict[str, Any]:
    report, layout = replay.report, replay.layout
    homes = {section.name: section for section in layout.sections}
    roster_wiring.stages(report, homes[".text.supervisor"])
    structure = report["installed_copy_structure"]
    exports = {name: row["entry"] for name, row in structure["entries"].items()}
    if (structure["text_sha256"] != digest_bytes(homes[".text.copy-service"].data)
            or exports["_start"] != report["entries"]["copy-service"]):
        raise ValueError("installed copy body differs")
    observed = report["observations"]["copy"]
    activation = roster_copy.inspect(layout.sections, exports, layout.tohost, config, observed)
    stack, = (grant for grant in activation["grants"] if grant["role"] == "service_stack")
    return {"allocation": _lifecycle(report), "ring": _queue(observed, config, stack["bytes"]),
            "declaration_sha256": report["inputs"][ring.DECLARATION],
            "protected_traffic": _traffic(report["observations"]["resident"]),
            "copy_text_sha256": structure["text_sha256"], "image_sha256": report["expected"]["image_sha256"],
            "trace_digest": report["expected"]["trace_digest"], "payload_sha256": digest_bytes(replay.payload),
            "profile_sha256": report["configuration_sha256"], "simulator_sha256": report["simulator_sha256"],
            "compiler_sha256": report["compiler_sha256"], "tables": report["tables"]}


def _activity(root: Path, inputs: dict[Path, bytes], helpers: dict[str, str]) -> tuple[dict[str, Any], roster_rebuild.Replay]:
    replay = roster_rebuild._replay(root, inputs)
    result = _measure(replay, copy_service.configuration(root))
    return ({"schema_version": 1, "scope": "retained six-member development activity",
             "current_execution": False, "full_roster": False, "production_admission": False,
             "milestone_acceptance": "open", "sources_sha256": helpers,
             "capture_manifest_sha256": roster_rebuild._CAPTURE_MANIFEST,
             "target_manifest_sha256": roster_rebuild._TARGET_MANIFEST, **result}, replay)


def analyze(root: Path) -> dict[str, Any]:
    root = root.resolve()
    inputs: dict[Path, bytes] = {}
    sources = (*python_dependencies.sources(root, ("tools/vos/cli/ring_measurement.py",)), ring.DECLARATION)
    helpers = file_digests(root, sources)
    result, _ = _activity(root, inputs, helpers)
    composition_copy._stable(inputs)
    if helpers != file_digests(root, sources):
        raise ValueError("installed measurement sources changed")
    return result
