# SPDX-License-Identifier: Apache-2.0
"""Measure the [two recovery publications](../../docs/implementation/contracts/roster-measurement.md#scheduled-recovery-measurement)
from the retained scalar client and timer observations.
"""

import gzip
import json
from collections.abc import Iterator
from itertools import pairwise
from pathlib import Path
from typing import Any, Final

from vos import (
    allocation_churn,
    boot_handoff,
    composition_copy,
    copy_partition,
    kernel_target,
    lifecycle_target,
    python_dependencies,
    ring,
    scalar_join,
    supervisor,
    supervisor_manifest,
)
from vos.jsonutil import unique_object
from vos.package_artifacts import canonical
from vos.receipts import digest_bytes, file_digests

_ARCHIVE: Final = "docs/implementation/retained-evidence/m71b-scheduled-client-20261229"
_MANIFEST: Final = "fd0a91007eadd215b76b69a85e92ae32dab112c717f278f76ac9c1ff167a8eea"


def _retained(root: Path, inputs: dict[Path, bytes]) -> tuple[dict[str, Any], str]:
    directory = root / _ARCHIVE
    index = composition_copy._capture(inputs, directory / "manifest.json", _MANIFEST)
    info = json.loads(index, object_pairs_hook=unique_object)["files"]["report.json.gz"]
    stored = composition_copy._capture(inputs, directory / "report.json.gz", info["stored_sha256"])
    raw = gzip.decompress(stored)
    if (info["path"] != "report.json.gz" or len(stored) != info["stored_bytes"]
            or len(raw) != info["bytes"] or digest_bytes(raw) != info["sha256"]):
        raise ValueError("scheduled recovery report differs from the retained manifest")
    return json.loads(raw, object_pairs_hook=unique_object), digest_bytes(raw)


def _natural(value: object, name: str) -> int:
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError(f"invalid scheduled {name}")
    return value


def _grants(root: Path, observed: dict[str, Any], scalar: allocation_churn.ScalarRetirement) -> dict[str, int]:
    """Match static constructions to the retired bits and the separate private reset."""
    def grant(phase: str, slot: str, base: int, width: int, mask: int) -> None:
        entries = [row for row in observed["static_grant_sites"]
                   if row["phase"] == phase and row["slot"] == slot]
        expected = {"base": base, "cursor": base, "length": width, "mask": mask, "sealed": False}
        if len(entries) != 1 or canonical({key: entries[0][key] for key in expected}) != canonical(expected):
            raise ValueError(f"scheduled grant differs at {phase} {slot}")

    count = lifecycle_target.GRANTS_PER_GENERATION
    base, width = lifecycle_target.DATA_BASE, kernel_target.RETIRED_BYTES
    bitmap, first = kernel_target.revocation_window(root, base)
    for generation, label in enumerate(("old", "fresh")):
        for index in range(count):
            grant("reset", f"{label} root {index}", base + width * (generation * count + index), width, 7)
    old_mask = first * ((1 << count) - 1)
    if (scalar.binding["added_bitmap_mask"] != old_mask or scalar.retirement["previous_bitmap_word"] != 0
            or scalar.private_base < base + 2 * count * width
            or scalar.private_end - scalar.private_base != copy_partition.OWNED_BYTES):
        raise ValueError("scheduled retired grants or private reset span differ")
    for phase, slot, mask in (("reset", "init c17", 7), ("reset", "private+96", 254), ("copy", "c10", 6)):
        grant(phase, slot, scalar.private_base, copy_partition.OWNED_BYTES, mask)
    return {"bitmap_address": bitmap, "added_mask": old_mask, "retired_grant_bytes": count * width,
            "private_reset_bytes": scalar.private_end - scalar.private_base}


def _schedule(observed: dict[str, Any], bound: dict[str, Any], policy: dict[str, Any],
              scalar: allocation_churn.ScalarRetirement) -> dict[str, Any]:
    releases, work = observed["release_instants"], observed["handler_steps"]
    boundary, period = bound["padded_boundary_steps"], bound["copy_slot_steps"]
    if (len(work) != 9 or len(releases) != len(work)
            or any(not 0 < _natural(value, "handler steps") <= bound["longest_path_steps"] for value in work)
            or boundary != 1 << bound["longest_path_steps"].bit_length()
            or period != 1 << bound["copy_reaction_steps"].bit_length()
            or bound["supervisor_reaction"]["slot_steps"] != lifecycle_target.SLOT):
        raise ValueError("scheduled row count, handler work or padding differs")
    origin = _natural(releases[0]["observed"] - boundary, "table origin")
    table = scalar_join.table_rows(origin, boundary, period, count=len(releases))
    for index, (kind, release, deadline) in enumerate(table):
        expected = {"kind": kind, "expected_kind": kind, "expected": release, "observed": release,
                    "written": release, "deadline": deadline, "expected_deadline": deadline,
                    "idle": index in (0, 4, 6)}
        if canonical(releases[index]) != canonical(expected):
            raise ValueError(f"scheduled release or deadline differs at row {index}")
    members = policy["restart_members"]
    requests = [[1, 2, 1, members, 3, 0], [2, 1, 1, members, 0, 0], [3, 2, 2, members, 3, 1]]
    acks = observed["acknowledgments"]
    if (canonical(observed["requests"]) != canonical(requests)
            or canonical(observed["later_ack_reads"]) != canonical([1, 2])
            or scalar.binding["sequence"] != 2 or scalar.binding["request_epoch"] != 1
            or scalar.binding["members"] != members or len(acks) != 3 or any(len(row) != 12 for row in acks)):
        raise ValueError("scheduled lifecycle publication differs")
    start, retirement, restart = (_natural(row[10], "ack clock") for row in acks)
    backoff = retirement + policy["backoff"][0]
    expected_acks = [[1, 0, 2, 1, 2, members, members, 3, 3, 0, start, 0],
                     [2, 0, 1, 2, 1, members, 0, 0, 3, 1, retirement, backoff],
                     [3, 0, 2, 2, 2, members, members, 3, 3, 1, restart, backoff]]
    if (canonical(acks) != canonical(expected_acks)
            or observed["retirement_acknowledgments"][0]["ack_clock_sample"] != retirement
            or restart < backoff
            or any(not table[i][2] < sample < table[i][2] + work[i + 1] <= table[i + 1][1]
                   for i, sample in ((1, start), (3, retirement), (7, restart)))):
        raise ValueError("scheduled acknowledgment or clock differs")
    return {"period": period, "boundary": boundary, "first_release": table[0][1],
            "restarted_copy_release": table[-1][1], "restarted_copy_deadline": table[-1][2],
            "retirement_ack": retirement, "restart_ack": restart, "ack_interval": restart - retirement,
            "idle_copy_releases": [row["observed"] for row in releases if row["idle"]]}


def _response(stages: dict[str, int]) -> dict[str, Any]:
    endpoints = list(stages.values())
    return {"trace_orders": stages, "instructions": endpoints[-1] - endpoints[0],
            "instructions_since_previous": {name: end - begin
                                            for (_, begin), (name, end) in pairwise(stages.items())}}


def _timeline(observed: dict[str, Any], retired: int, clocks: dict[str, Any]) -> dict[str, Any]:
    """Consume the three streams in cross-partition order, including rejected client attempts."""
    service = iter(observed["copy_recovery_events"])
    client = iter(observed["client_results"])
    timer = iter(observed["scheduled_queue_visits"])
    previous = 0

    def mark(order: object, name: str) -> int:
        nonlocal previous
        current = _natural(order, name)
        if not previous < current < retired:
            raise ValueError(f"scheduled {name} out of order")
        previous = current
        return current

    def take(stream: Iterator[Any], name: str, value: int | None = None) -> int:
        row = next(stream, None)
        if (not isinstance(row, list) or len(row) != 3 or row[1] != name
                or type(row[2]) is not int or (value is not None and row[2] != value)):
            raise ValueError(f"scheduled event differs at {name}")
        order = mark(row[0], name)
        return order if value is not None else _natural(row[2], name)

    def enter(generation: int) -> int:
        start = take(service, "entry", generation)
        take(service, "reset-index", 0)
        take(service, "reset-index", 1)
        take(service, "generation", generation)
        return start

    def identity(prefix: str, expected_generation: int) -> dict[str, int]:
        session = take(client, f"{prefix}-session")
        generation = take(client, f"{prefix}-generation")
        request = take(client, f"{prefix}-request")
        if (session, generation, request) != (11, expected_generation, 7):
            raise ValueError(f"scheduled {prefix} client identity differs")
        return {"session": session, "generation": generation, "request_id": request}

    def sample(label: str, queued: int) -> int:
        take(timer, f"wait-{label}", 1)
        interrupt = take(timer, "timer", 1)
        clock = take(timer, "clock")
        deadline = clocks["restarted_copy_deadline"] + queued * clocks["period"]
        delay = clock - deadline
        if not 0 <= delay < clocks["period"] or clocks.setdefault("sampling_delay", delay) != delay:
            raise ValueError(f"scheduled {label} sampling delay differs")
        clocks[f"{label}_sample"] = clock
        take(timer, "produced", queued)
        take(timer, "consumed", 0)
        take(timer, "armed", 0)
        take(timer, "generation", 2)
        take(timer, "deadline", deadline + clocks["period"])
        return interrupt

    enter(1)
    old = {"publication": take(service, "publish-request-7", 123), "fault": take(service, "fault", 28)}
    take(client, "entry", 1)
    old_id = identity("old", 1)
    take(client, "saved-byte", 123)
    old["acquisition"] = take(client, "acquired", 1)
    take(client, "return", 1)
    ack = observed["retirement_acknowledgments"][0]
    for phase in ("request", "bitmap_before", "bitmap", "bitmap_readback"):
        old[phase] = mark(ack[f"{phase}_trace_order"], phase)
    for phase in ("begin", "end", "finish"):
        old[f"reset_{phase}"] = mark(observed["copy_reset"][f"{phase}_trace_order"], phase)
    old["retirement_ack"] = mark(ack["ack_trace_order"], "retirement acknowledgment")
    old["restart_entry"] = enter(2)
    old["empty_timer"] = sample("empty", 0)
    take(client, "entry", 2)
    old["retirement_result"] = take(client, "retirement-result", 2)
    repeat = take(client, "repeat-retirement-result", 0)
    take(client, "return", 2)
    take(timer, "resume-empty", 1)
    fresh = {"publication": take(service, "publish-request-7", 124), "live_timer": sample("live", 1)}
    take(client, "entry", 2)
    fresh_id = identity("fresh", 2)
    fresh["stale_refusal"] = take(client, "stale-result", 0)
    fresh["delayed_refusal"] = take(client, "delayed-result", 0)
    take(client, "return", 3)
    fresh["resume"] = take(timer, "resume-live", 1)
    fresh["notification"] = take(service, "notify", 1)
    fresh["payload"] = take(service, "payload", 124)
    fresh["terminal"] = take(service, "terminal", 1)
    take(service, "read-result", 124)
    fresh["post_terminal_fault"] = take(service, "fault", 28)
    take(client, "entry", 2)
    fresh["delivered_byte"] = take(client, "delivered-byte", 124)
    fresh["delivery_result"] = take(client, "delivery-result", 1)
    duplicate = take(client, "duplicate-result", 0)
    take(client, "return", 4)
    if any(list(stream) for stream in (service, client, timer)):
        raise ValueError("extra scheduled events")
    clocks["sample_interval"] = clocks["live_sample"] - clocks["empty_sample"]
    # Refusal probes after the response lie outside the measured latency.
    return {"interrupted": {**_response(old), "identity": old_id, "repeat_refusal": repeat},
            "fresh": {**_response(fresh), "identity": fresh_id, "duplicate_refusal": duplicate},
            "sampled_occupancy": [0, 1]}


def _measure(root: Path, report: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    case, = (row for row in report["results"] if row["name"] == "scheduled")
    scalar = allocation_churn.scalar_retirement(case)
    binding = case["manifest_binding"]
    expected = digest_bytes(supervisor_manifest.manifest_bytes(payload))
    installed = {"base": lifecycle_target.IMAGE_MANIFEST_BASE, "bytes": supervisor_manifest.SLOT,
                 "permissions": "r", "sha256": digest_bytes(supervisor_manifest.slot_bytes(payload))}
    observed = case["observations"]
    if (any(report[key] is not True for key in ("ok", "inputs_unchanged", "generated_manifest", "image_manifest"))
            or report["production_admission"] is not False or report["milestone_acceptance"] != "open"
            or report["expected_manifest_sha256"] != expected or binding["expected_manifest_sha256"] != expected
            or binding["production_manifest"] != report["production_manifest"]
            or binding["authenticated_boot"] is not False or binding["production_admission"] is not False
            or binding["image_sha256"] != scalar.image_sha256 or binding["manifest_load"] != installed
            or not observed["facts"] or any(value is not True for value in observed["facts"].values())):
        raise ValueError("scheduled case or installed policy differs")
    resources = _grants(root, observed, scalar)
    clocks = _schedule(observed, report["bound"], payload["policy"], scalar)
    timeline = _timeline(observed, _natural(case["boot_observation"]["retired"], "retired instructions"), clocks)
    return {"image_sha256": scalar.image_sha256, "trace_sha256": scalar.trace_sha256,
            "declaration_sha256": report["sources"][ring.DECLARATION],
            "caller_sha256": report["sources"]["tools/vos/copy_partition.py"],
            "external": report["external"], "manifest_binding": binding, "grants": resources,
            "logical_ticks": clocks, **timeline}


def _activity(root: Path, inputs: dict[Path, bytes], helpers: dict[str, str],
              projections: dict[str, bytes]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    report, digest = _retained(root, inputs)
    payload = json.loads(projections["manifest.json"], object_pairs_hook=unique_object)["payload"]
    result = _measure(root, report, payload)
    return ({"schema_version": 1, "scope": "retained scheduled scalar recovery observations",
             "raw_trace_replayed": False, "full_roster": False, "production_admission": False,
             "milestone_acceptance": "open", "sources_sha256": helpers,
             "current_projections": {name: digest_bytes(blob) for name, blob in projections.items()},
             "archive_manifest_sha256": _MANIFEST, "report_sha256": digest, **result}, report, payload)


def analyze(root: Path) -> dict[str, Any]:
    root = root.resolve()
    inputs: dict[Path, bytes] = {}
    sources = (*python_dependencies.sources(root, ("tools/vos/cli/ring_measurement.py",)),
               boot_handoff.MAIN_CONFIG, "model/model/core/cap_format.sail")
    helpers = file_digests(root, sources)
    projections = supervisor.checked_manifest(root)
    result, _, _ = _activity(root, inputs, helpers, projections)
    composition_copy._stable(inputs)
    if helpers != file_digests(root, sources) or projections != supervisor.checked_manifest(root):
        raise ValueError("scheduled measurement sources or projections changed during replay")
    return result
