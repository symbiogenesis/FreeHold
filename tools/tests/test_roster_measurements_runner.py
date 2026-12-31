# SPDX-License-Identifier: Apache-2.0
"""Exercise the [shared copy replay](../vos/roster_measurements_runner.py#analyze_retained_captures)."""

import json
import tempfile
from copy import deepcopy
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_ipc_timeline import _run
from vos import copy_measurement, ipc_timeline, ring
from vos import roster_measurements_runner as runner
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record

_ROOT = TOOLS.parent


def _timelines(report: dict[str, Any], args: list[str]) -> None:
    # Reuse the checked pair for every projection and comparison.
    with patch.object(runner, "analyze_retained_captures", return_value=report):
        text = _run(*args, "lower", "--json")
        lower = json.loads(text, object_pairs_hook=unique_object)
        ensure("payload" not in text and "delivered_byte" not in text, "timeline includes data")
        with tempfile.TemporaryDirectory(prefix="vos-timed-") as directory:
            path = Path(directory) / "lower.json"
            path.write_bytes(text.encode())
            ensure("observations match" in _run(*args, "lower", "--compare", str(path)), "same timeline differs")
            upper = json.loads(_run(*args, "upper", "--compare", str(path), "--json", status=1),
                               object_pairs_hook=unique_object)
            ensure(upper["comparison"]["first_difference"] == {"request": 33, "field": "request count"},
                   "matching placements differ before the first full queue")
        with patch.dict(report, within_trial_limits=False):
            failed = json.loads(_run(*args, "lower", "--json", status=1), object_pairs_hook=unique_object)
            ensure("placements" in failed and "requests" not in failed, "showed a timeline for a failed trial")
    for name, view in (("lower", lower), ("upper", upper)):
        item = report["placements"][name]
        queue = item["ring"]["rings"][0]
        rows = view["requests"]
        ensure(view["placement"] == name and view["trial"] == report["trial"]
               and view["within_trial_limits"] == {"lower": True, "upper": True}, "lost trial limits or verdicts")
        ensure(len(rows) == queue["request_count"] and all(row["unobserved"] == ["session"]
               and row["session"] is None for row in rows), "unobserved session or request lost")
        events = [event for row in rows for event in row["events"]]
        ensure(sum(event["event"] == "notification" for event in events) == queue["observed_notifications"]
               and sum(event["event"] == "no wake requested" for event in events)
               == len(rows) - queue["observed_notifications"], "coalesced wake misreported")
        for row, delivery in zip(rows, item["response"]["deliveries"], strict=True):
            ensure(row["publication"] == delivery["publication_order"] and row["request_id"] == delivery["request"]
                   and row["generation"] == delivery["generation"]
                   and row["events"][-1] == {"event": "last output read", "source": "caller",
                                             "position": delivery["client_order"]}, "request reuse lost delivery")
    capacity = report["placements"]["upper"]["ring"]["rings"][0]["capacity"]
    first, reused = upper["requests"][0], upper["requests"][capacity]
    ensure(first["events"][0]["source"] == reused["events"][0]["source"] == "slot 0"
           and first["publication"] != reused["publication"], "merged publications after slot reuse")
    changed = deepcopy(lower)
    with patch.dict(changed["within_trial_limits"], upper=False):
        _refused(partial(ipc_timeline.compare, lower, json.dumps(changed).encode()), "baseline trial verdicts")
    with patch.dict(changed["trial"], response_budget_ticks=True):
        _refused(partial(ipc_timeline.compare, lower, json.dumps(changed).encode()), "positive integer")
    del changed["requests"][0]["events"][3]
    ensure(ipc_timeline.compare(lower, json.dumps(changed).encode())["first_difference"]["event"] == 4,
           "missing notification not localized")
    changed["requests"][0]["operation"] = "changed"
    ensure(ipc_timeline.compare(lower, json.dumps(changed).encode())["first_difference"]
           == {"request": 1, "field": "operation"}, "changed operation not localized")
    item = report["placements"]["lower"]
    slot = item["slots"]["deliveries"][0]
    charge = next(req for visit in item["ring"]["rings"][0]["activations"] for req in visit["requests"])
    check = partial(ipc_timeline.timed, report, "lower")
    with patch.dict(report["placements"]["upper"], within_trial_limits=False):
        _refused(check, "both trial verdicts")
    for target, key, value in ((slot, "publication_order", 0), (slot, "submitted_order", slot["reclaimed_order"]),
                               (item["work"]["accounting"]["requests"][0], "visit", -1),
                               (charge, "cost", 0),
                               (charge["observed"], "notifications", 0)):
        with patch.dict(target, {key: value}):
            _refused(check, "timed request")


def _retained_analysis() -> None:
    args = ["--replay-copy", "--sweep-budget-ticks", "518", "--quarantine-bytes", "8",
            "--response-budget-ticks", "77880"]
    report = json.loads(_run(*args, "--json"), object_pairs_hook=unique_object)
    ensure(report["schema_version"] == 7 and report["within_trial_limits"],
           str(report.get("reason", "trial limits exceeded")))
    ensure(not report["full_roster"] and not report["production_admission"] and not report["installed_reservations"]
           and report["milestone_acceptance"] == "open", "overstated standalone evidence")
    ensure(set(report["placements"]) == {"lower", "upper"}, "missing placements")
    _timelines(report, [*args, "--timeline"])
    limits = ring.declaration(_ROOT)["worlds"][0]["ring"]
    archive = json.loads(read_record(_ROOT / runner.ARCHIVE / "report.json"), object_pairs_hook=unique_object)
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
        history = item["holder_history"]
        stack, saved = history["stack"], history["saved"]
        inventory = item["holder_inventory"]
        ensure(inventory["retired_registers_before_clear"] == ["X10"]
               and inventory["tagged_registers_at_barrier"] == ["S28", "X13", "X14", "X2", "X4"]
               and inventory["cleared_addresses"] == [saved["base"], saved["base"] + 64]
               and inventory["tagged_stores"] > inventory["tagged_destinations"] == 35
               and inventory["tags_at_retirement"] == inventory["surviving_tags"] + 2 == 33,
               "tag inventory differs from swept addresses or observed register clears")
        ensure(stack["checked_bytes"] + saved["checked_bytes"] == domain["swept_capability_bytes_total"]
               and stack["written_granules"] == 31 and stack["tags_before_sweep"] == 29
               and stack["cleared_tags"] == 0 and stack["stores"] == (3153 if name == "lower" else 49985)
               and saved["written_granules"] == saved["tags_before_sweep"] == saved["stores"] == 4
               and saved["cleared_tags"] == 2, "holder store coverage differs from the reclaimed footprint")
        observed = queue["rings"][0]
        work = item["work"]
        entries = work["entries"]
        windows = work["visits"]
        expected_takes = observed["request_count"] + 2
        ensure(entries["vos_copy_take"]["calls"] == expected_takes
               and entries["vos_copy_notify"]["calls"] == observed["request_count"]
               and entries["vos_copy_submit"]["calls"] == observed["request_count"] + (4 if name == "upper" else 0)
               and entries["vos_copy_prepare_sleep"]["calls"] == observed["observed_notifications"]
               and entries["vos_copy_init_generation"]["calls"] == 1, "unexpected public routine counts")
        execution = item["execution"]
        ensure(execution["calls"] == work["public_calls"]
               and execution["instructions"] == work["service_instructions"]
               and execution["instructions"] + execution["caller_instructions"] == windows[-1]["end_order"] + 2
               and execution["caller_register_writes"] > execution["caller_accesses"] > observed["request_count"]
               and execution["scalar_writes"] > execution["capability_writes"] > work["nested_calls"]
               and execution["scalar_accesses"] > item["slots"]["live_id_reads"] + 5 * limits["capacity"]
               and execution["capability_accesses"] >= 2 * work["nested_calls"],
               "incomplete independent instruction comparison")
        ensure(work["nested_calls"] > work["public_calls"] and work["body_sha256"] == archive["service_sha256"]
               and all(e["maximum"] <= e["conditional_bound"] for e in entries.values())
               and sum(e["instructions"] for e in entries.values()) == work["service_instructions"],
               "missing nested work or exceeded call bound")
        ensure(sum(w["service_instructions"] for w in windows) == entries["vos_copy_take"]["instructions"]
               and sum(w["requests"] for w in windows) == observed["request_count"]
               and all(w["caller_instructions"] > 0 and w["service_instructions"] > 0
                       and w["caller_instructions"] + w["service_instructions"] == w["end_order"] - w["begin_order"]
                       for w in windows), "service work missing from visit clocks")
        loops = work["loops"]
        ensure(loops["vos_copy_init_generation_slots"]["observed_peak"] == limits["capacity"] + 1
               and loops["vos_copy_submit_snapshot"]["observed_peak"] == observed["queue_high_water"]
               and loops["vos_copy_stage"]["observed_peak"] == 2, "missing loop visits")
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
        response = item["response"]
        divisor = response["instructions_per_tick"]
        bursts = {burst["arm_order"]: burst for burst in response["bursts"]}
        deliveries = response["deliveries"]
        ledger = work["accounting"]
        ensure(sum(ledger["ticks"].values()) == ledger["end_order_exclusive"] // divisor
               and ledger["instructions"]["take"] + ledger["instructions"]["empty_take"]
               == entries["vos_copy_take"]["instructions"]
               and ledger["instructions"]["submit"] + ledger["instructions"].get("refused_submit", 0)
               == entries["vos_copy_submit"]["instructions"]
               and ledger["overhead_declaration_units"] == len(windows), "missing exclusive work")
        refused = 0
        for d, account in zip(deliveries, ledger["requests"], strict=True):
            window = windows[account["visit"]]
            phases = account["ticks"]
            ensure(account["publication_order"] == d["publication_order"]
                   and window["begin_order"] < d["service_order"] < d["client_order"] < window["end_order"]
                   and sum(account["instructions"].values()) == d["client_order"] - d["publication_order"]
                   and sum(phases.values()) == d["client_ticks"]
                   and sum(n for k, n in phases.items() if k.startswith("wait_")) == d["wait_ticks"],
                   "incorrect work within observed response")
            refused += int(account["instructions"].get("wait_refused_submit", 0) > 0)
        ensure(refused == (limits["index_span"] if name == "upper" else 0), "missing wait on full refusal")
        slots = item["slots"]
        count = observed["request_count"]
        ensure(slots["initialized"] == limits["capacity"] and slots["used"] == min(count, limits["capacity"])
               and slots["reuses"] == count - slots["used"]
               and slots["full_refusals"] == (4 if name == "upper" else 0)
               and slots["live_id_reads"] == sum(b["offered"] * (b["offered"] - 1) // 2 for b in bursts.values()),
               "missing slot, refused submit or live request scan")
        for index, (row, delivery) in enumerate(zip(slots["deliveries"], deliveries, strict=True)):
            ensure(row["slot"] == index % limits["capacity"]
                   and row["submitted_order"] < row["publication_order"] == delivery["publication_order"]
                   < delivery["service_order"] < row["reclaimed_order"] < row["tail_order"] == delivery["tail_order"],
                   "slot publication or completion differs from the charged request")
        ensure(response["within_budget"] is True and not response["late_publications"]
               and len(deliveries) == observed["request_count"] and len(bursts) == observed["observed_notifications"],
               "missing response or terminal equality failed")
        ensure([b["offered"] for b in bursts.values() if "refused_snapshot_order" in b]
               == ([limits["capacity"]] * 4 if name == "upper" else []), "missing full-queue snapshots")
        for d in deliveries:
            arm = d["arm_order"]
            burst = bursts[arm]
            pub = d["publication_order"]
            ensure(arm < burst["recheck_order"] < pub < d["exchange_order"] < d["service_order"]
                   < d["tail_order"] < d["client_order"]
                   and (d["exchange_order"] < burst["send_order"]) == (d["request"] == 1),
                   "arm, service and completion ordered incorrectly")
            for field in ("tail", "client"):
                ensure(d[f"{field}_ticks"] == d[f"{field}_order"] // divisor - pub // divisor,
                       "rounded latency after subtraction rather than each endpoint")
        groups = response["groups"]
        single, multi = groups["1"], groups[str(limits["max_batch_size"])]
        ensure(single["max_tail_ticks"] == multi["max_tail_ticks"] == 3206
               and single["max_client_ticks"] == multi["max_client_ticks"] == 3226
               and (single["total_client_ticks"], multi["total_client_ticks"]) == (42244, 41341),
               "matched response populations differ")
        if name == "upper":
            ensure(groups["full_queues"]["max_client_ticks"] == 77880
                   and groups["full_queues"]["requests"] == limits["index_span"], "missing wrap responses")
        else:
            ensure("full_queues" not in groups, "invented a full queue")
        peak = max(d["client_ticks"] for d in deliveries)
        charges = archive["results"][name]["charges"]
        shorter = runner._responses(response, charges, limits["max_batch_size"], runner.Trial(518, 8, peak - 1))
        ensure(shorter["within_budget"] is False and shorter["late_publications"]
               == [d["publication_order"] for d in deliveries if d["client_ticks"] == peak],
               "misattributed a late response across reused IDs")
        ensure(runner._responses(response, charges, limits["max_batch_size"], runner.Trial(518, 8))["within_budget"]
               is None, "no trial budget supplied")
        damaged = deepcopy(response)
        damaged["deliveries"][1]["publication_order"] = deliveries[0]["publication_order"]
        _refused(partial(runner._responses, damaged, charges, limits["max_batch_size"], runner.Trial(518, 8)),
                 "response population")
        _refused(partial(copy_measurement.compare_responses, response, damaged), "translated deliveries")


def _controls() -> None:
    report = json.loads(read_record(_ROOT / runner.ARCHIVE / "report.json"), object_pairs_hook=unique_object)
    retained = report["results"]["upper"]
    declaration = (_ROOT / ring.DECLARATION).read_bytes()
    _refused(lambda: runner.Trial(0, 8), "positive integers")
    _refused(lambda: runner.Trial(518, True), "positive integers")
    _refused(lambda: runner.Trial(518, 8, False), "positive integers")
    _refused(lambda: runner.Trial(518, 8, 0), "positive integers")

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
