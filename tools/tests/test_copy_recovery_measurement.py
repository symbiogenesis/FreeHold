# SPDX-License-Identifier: Apache-2.0
"""Exercise [retained recovery accounting](../vos/copy_recovery_measurement.py#analyze)."""

import io
import json
from contextlib import redirect_stdout
from copy import deepcopy
from functools import partial
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import copy_recovery_measurement as recovery
from vos import supervisor
from vos.cli import ring_measurement
from vos.jsonutil import unique_object

_ROOT = TOOLS.parent


def _replay() -> None:
    with redirect_stdout(io.StringIO()) as stream:
        status = ring_measurement.main(["--replay-recovery", "--json"])
    report = json.loads(stream.getvalue(), object_pairs_hook=unique_object)
    ensure(status == 0, str(report.get("reason", "scheduled measurement failed")))
    ensure(report["milestone_acceptance"] == "open" and not report["raw_trace_replayed"]
           and not report["production_admission"] and not report["full_roster"], "overstated observation scope")
    ensure(report["grants"]["retired_grant_bytes"] == 24 and report["grants"]["private_reset_bytes"] == 524288
           and report["grants"]["added_mask"] == 7, "retired grants conflated with reset")
    ensure(report["manifest_binding"]["image_sha256"] == report["image_sha256"]
           and report["manifest_binding"]["manifest_load"]["permissions"] == "r"
           and report["report_sha256"] == "2d20090f24b9fc3bd4f3c9f8c15b0c11f11cd1ad0f985f9e8b4ab5033122c08c",
           "unbound recovery report")
    for name, distance in (("interrupted", 25887678), ("fresh", 263062)):
        response = report[name]
        ensure(response["instructions"] == sum(response["instructions_since_previous"].values()) == distance,
               f"unaccounted {name} instructions")
    ensure(report["interrupted"]["instructions_since_previous"]["restart_entry"] == 17626981
           and report["fresh"]["trace_orders"]["terminal"] == 39160646, "wrong recovery endpoints")
    clocks = report["logical_ticks"]
    ensure(clocks["ack_interval"] == 14221230 and clocks["sample_interval"] == clocks["period"] == 262144
           and clocks["sampling_delay"] == 59 and report["sampled_occupancy"] == [0, 1],
           "scheduled clock or queue sample differs")


def _case(report: dict[str, Any]) -> dict[str, Any]:
    return next(row for row in report["results"] if row["name"] == "scheduled")


def _stream_controls() -> None:
    report, _ = recovery._retained(_ROOT, {})
    observed = _case(report)["observations"]
    clocks = {"restarted_copy_deadline": observed["release_instants"][-1]["deadline"],
              "period": report["bound"]["copy_slot_steps"]}
    retired = _case(report)["boot_observation"]["retired"]
    for key in ("scheduled_queue_visits", "client_results", "copy_recovery_events"):
        for index, row in enumerate(observed[key]):
            for mutation in ("drop", "value", "order"):
                altered = deepcopy(observed[key])
                if mutation == "drop":
                    del altered[index]
                elif mutation == "value":
                    altered[index][2] = row[2] + 1
                else:
                    altered[index][0] = retired
                _refused(partial(recovery._timeline, {**observed, key: altered}, retired, clocks.copy()), "scheduled")
        extra = [*observed[key], observed[key][-1]]
        _refused(partial(recovery._timeline, {**observed, key: extra}, retired, clocks.copy()),
                 "extra scheduled")
    client = deepcopy(observed["client_results"])
    client[7][0] = observed["scheduled_queue_visits"][7][0]
    _refused(partial(recovery._timeline, {**observed, "client_results": client}, retired, clocks.copy()),
             "out of order")


def _binding_controls() -> None:
    report, _ = recovery._retained(_ROOT, {})
    policy = json.loads(supervisor.checked_manifest(_ROOT)["manifest.json"], object_pairs_hook=unique_object)["payload"]
    for path, value, reason in (
            (("manifest_binding", "manifest_load", "permissions"), "rw", "installed policy"),
            (("observations", "release_instants", 8, "deadline"), 40346212, "deadline"),
            (("observations", "release_instants", 6, "idle"), False, "deadline"),
            (("observations", "acknowledgments", 1, 10), 21686696, "acknowledgment"),
            (("observations", "acknowledgments", 2, 11), 21686697, "acknowledgment"),
            (("observations", "handler_steps", 1), 4194305, "handler work"),
            (("observations", "copy_reset", "span_base"), 2148007944, "grant differs"),
            (("observations", "copy_reset", "cleared_bytes"), 524280, "private reset span"),
            (("observations", "retirement_acknowledgments", 0, "ack_trace_order"), 38632873, "out of order"),
            (("observations", "retirement_acknowledgments", 0, "observed_bitmap_word"), 6, "bitmap"),
            (("observations", "requests", 2, 2), 1, "publication")):
        altered = deepcopy(report)
        obj: Any = _case(altered)
        for part in path[:-1]:
            obj = obj[part]
        obj[path[-1]] = value
        _refused(partial(recovery._measure, _ROOT, altered, policy), reason)


def cases() -> list[Case]:
    return [
        Case("measure scheduled restart and delivery under the retained image policy", _replay),
        Case("drop, change and reorder every recorded queue, client and service endpoint", _stream_controls),
        Case("refuse mismatched reset, grants, release table, acknowledgment and manifest", _binding_controls),
    ]
