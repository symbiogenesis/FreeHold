# SPDX-License-Identifier: Apache-2.0
"""Exercise the [shared copy replay](../vos/roster_measurements_runner.py#analyze_retained_captures)."""

import io
import json
from contextlib import redirect_stdout
from copy import deepcopy
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import ring
from vos import roster_measurements_runner as runner
from vos.cli import ring_measurement
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record

_ROOT = TOOLS.parent


def _retained_analysis() -> None:
    args = ["--replay-copy", "--sweep-budget-ticks", "518", "--quarantine-bytes", "8", "--json"]
    with redirect_stdout(io.StringIO()) as stream:
        status = ring_measurement.main(args)
    report = json.loads(stream.getvalue(), object_pairs_hook=unique_object)
    ensure(status == 0 and report["within_trial_limits"], str(report.get("reason", "trial limits exceeded")))
    ensure(not report["full_roster"] and not report["production_admission"] and not report["installed_reservations"]
           and report["milestone_acceptance"] == "open", "overstated standalone evidence")
    ensure(set(report["placements"]) == {"lower", "upper"}, "missing placements")
    limits = ring.declaration(_ROOT)["worlds"][0]["ring"]
    for name, item in report["placements"].items():
        churn, queue = item["allocation"], item["ring"]
        ensure(churn["window"] == queue["window"] and queue["window"]["tick_hz"] == 500_000_000,
               "model CLINT window differs across analyzers")
        ensure(all(churn["identity"][key] == value for key, value in queue["identity"].items())
               and queue["identity"]["image_sha256"] == item["elf_sha256"]
               and queue["identity"]["roster_revision"] == report["archive_revision"]
               and churn["identity"]["capture_sha256"] != queue["capture_sha256"], "unbound captures")
        domain = churn["domains"][0]
        ensure(domain["swept_capability_bytes_total"] == 16512 and domain["quarantine_peak_bytes"] == 8
               and domain["sweep_ticks_total"] == 518 and domain["background_margin_ticks"] == 0
               and domain["quarantine_margin_bytes"] == 0 and domain["teardown_count"] == 1
               and domain["quarantine_peak_tick"] + 536 == churn["window"]["end_tick"],
               "retirement interval, sweep service or grant size differs")
        ensure(not item["reclamation"]["scheduled_kernel_sweep"], "misreported sweep authority")
        observed = queue["rings"][0]
        ensure(queue["verdict"] == "within_limits" and observed["max_activation_cost"] == 11889
               and observed["batch_high_water"] == limits["max_batch_size"]
               and observed["observed_notifications"] == observed["generated_notifications"]
               and observed["unmeasured_tail_ticks"] > 0, "unbound charge or hidden tail")
        if name == "upper":
            ensure(observed["queue_high_water"] == limits["capacity"]
                   and observed["request_count"] == 32 + limits["index_span"], "missing full queue or index wrap")
        else:
            ensure(observed["queue_high_water"] == limits["max_batch_size"] and observed["request_count"] == 32,
                   "wrong lower queue population")
        one, batch = item["matched_policies"]["1"], item["matched_policies"][str(limits["max_batch_size"])]
        ensure(one["requests"] == batch["requests"] == 16 and one["request_cost"] == batch["request_cost"]
               and one["empty_drains"] == batch["empty_drains"] == 1
               and one["notifications"] == batch["notifications"] == 3
               and one["visits"] == one["overhead_cost"] == 17
               and batch["visits"] == batch["overhead_cost"] == 4
               and (one["visit_ticks"], batch["visit_ticks"]) == (5120, 4944), "unmatched scalar workloads")


def _controls() -> None:
    report = json.loads(read_record(_ROOT / runner.ARCHIVE / "report.json"), object_pairs_hook=unique_object)
    retained = report["results"]["upper"]
    declaration = (_ROOT / ring.DECLARATION).read_bytes()
    _refused(lambda: runner.Trial(0, 8), "positive integers")
    _refused(lambda: runner.Trial(518, True), "positive integers")

    def check(row: dict[str, Any]) -> dict[str, Any]:
        return runner._analyze(_ROOT, retained, row, declaration, 500_000_000, runner.Trial(517, 7),
                               report["profile_sha256"])

    item = check(retained)
    ensure(not item["within_trial_limits"] and item["ring"]["verdict"] == "within_limits"
           and len(item["allocation"]["findings"]) == 2, "failed to separate the two limit decisions")
    row = deepcopy(retained)
    row["reclamation"]["ticks"]["reuse_clock"] = row["reclamation"]["ticks"]["retire_clock"] - 1
    _refused(lambda: check(row), "barrier-to-reuse")
    row = deepcopy(retained)
    row["reclamation"]["quarantined_bytes"] += 1
    _refused(lambda: check(row), "capture_sha256")
    row = deepcopy(retained)
    row["reclamation"]["sweep_quanta"].pop()
    _refused(lambda: check(row), "swept footprint")
    row = deepcopy(retained)
    row["activations"][-1]["requests"][0]["validation_cost"] += 1
    _refused(lambda: check(row), "capture_sha256")
    row = deepcopy(retained)
    row["visits"][0]["elapsed_ticks"] += 1
    _refused(lambda: check(row), "differ from the retained report")


def cases() -> list[Case]:
    return [
        Case("reassemble both timed images and analyze the two shared trace captures", _retained_analysis),
        Case("separate reservation excess from stale debits, sweep and timing evidence", _controls),
    ]
