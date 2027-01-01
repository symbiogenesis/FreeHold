# SPDX-License-Identifier: Apache-2.0
"""Exercise the [copy request monitor](../vos/ipc_monitor.py#check) on short histories and retained traces."""

import json
from functools import partial
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_ipc_timeline import _run
from vos import ipc_monitor
from vos import roster_measurements_runner as runner
from vos.jsonutil import unique_object


def _prefixes() -> None:
    for divisor in range(1, 5):
        for publication in range(1, 9):
            deadline = (publication // divisor + 8) * divisor
            events = (("take", publication + 2), ("reclaimed", publication + 3),
                      ("tail", deadline - 1), ("client", deadline))
            check = partial(ipc_monitor.check, publication, dispatch=(publication + 1, deadline + 2 * divisor),
                            through=deadline + 2 * divisor, divisor=divisor, budget=8)
            result = check(events)
            ensure(result == ipc_monitor.Diagnosis(None, "observed", "within_trial", 7, 8), "deadline edge")
            late = (*events[:-1], ("client", deadline + divisor))
            ensure(check(late).response == "late", "missed one tick late")
            for i in range(len(events)):
                prefix = events[:i]
                missing = check(prefix, through=deadline + divisor - 1)
                ensure(missing.response == "incomplete", "diagnosed a stall during the last permitted tick")
                ensure(check(prefix).response == ("missing_client_read" if i == 3 else "stalled_service"),
                       "wrong stalled edge")
                name, order = events[i]
                duplicate = events[:i + 1] + events[i:]
                ensure(check(duplicate).illegal_edge == f"{name} at {order}", "missed duplicate")
            ensure(check((), dispatch=None).visit == "missed", "missed visit")
            ensure(check((), through=publication + 1).visit == "observed",
                   "prefix ending at dispatch lost a covered visit")
            _refused(partial(check, (), through=publication), "visit interval")
            _refused(partial(check, events, through=deadline - 1), "past capture")
            ensure(check((), dispatch=(deadline + divisor, deadline + 2 * divisor)).response == "late_visit",
                   "charged delayed dispatch as stalled service")
            for unknown in (partial(check, divisor=None), partial(check, through=None)):
                absent = unknown((), dispatch=None)
                ensure(absent.visit == absent.response == "incomplete", "assumed an unobserved deadline")
                ensure(unknown(events).response == "incomplete", "accepted missing clock")
            both = check((*events, ("tail", deadline + 1)), dispatch=None)
            ensure(both.visit == "missed" and both.illegal_edge is not None, "schedule failure hid safety failure")
    probe = partial(ipc_monitor.check, 1, dispatch=(2, 12), through=10, divisor=1, budget=8)
    _refused(partial(probe, (), through=True), "capture endpoint")
    _refused(partial(probe, (), dispatch=(2, 2)), "visit interval")
    # JSON numbers with a fractional part must not pass as instruction counts.
    malformed = json.loads('{"end": 12.0, "take": 3.0}', object_pairs_hook=unique_object)
    _refused(partial(probe, (), dispatch=(2, malformed["end"])), "visit interval")
    _refused(partial(probe, (("take", malformed["take"]),)), "event order")
    _refused(partial(probe, (), divisor=False), "request clock")


def _replay() -> None:
    root = TOOLS.parent
    # Reuse one checked pair across all CLI and changed-copy controls.
    report = runner.analyze_retained_captures(root, runner.Trial(518, 8, 77880))
    args = ["--replay-copy", "--monitor", "--sweep-budget-ticks", "518", "--quarantine-bytes", "8",
            "--response-budget-ticks", "77880"]
    with patch.object(runner, "analyze_retained_captures", return_value=report):
        text = _run(*args, "--json")
        result = json.loads(text, object_pairs_hook=unique_object)
        ensure(result["passed"] and not result["production_admission"] and not result["full_roster"]
               and result["milestone_acceptance"] == "open" and "payload" not in text, "monitor overstated scope")
        for identity in ("archive_revision", "manifest_sha256", "profile_sha256", "sources_sha256"):
            ensure(result[identity] == report[identity], f"lost replay identity {identity}")
        for name, item in report["placements"].items():
            checked = result["placements"][name]
            windows = item["work"]["visits"]
            rows = checked["requests"]
            ensure(checked["visits"] == len(windows) and checked["idle_visits"] == 2
                   and checked["raw_trace_sha256"] == item["raw_trace_sha256"]
                   and checked["session"] is None and checked["image_sha256"] == item["elf_sha256"],
                   "missing visits or wrong capture")
            for row, delivery in zip(rows, item["response"]["deliveries"], strict=True):
                ensure(row["client_ticks"] == delivery["client_ticks"] and row["tail_ticks"] == delivery["tail_ticks"]
                       and row["publication"] == delivery["publication_order"], "incorrect response interval")
            with patch.dict(windows[0], requests=1):
                _refused(partial(ipc_monitor.analyze, root, report), "visit 0")
            ensure(windows[0]["requests"] == 0, "missing idle visit control")
            with patch.dict(item["work"], visits=windows[1:]):
                _refused(partial(ipc_monitor.analyze, root, report), "visit count")
            for invalid in (None, 0, -1, True):
                with patch.dict(item["response"], instructions_per_tick=invalid):
                    _refused(partial(ipc_monitor.analyze, root, report), "copy clock")
            with patch.dict(item["work"]["accounting"]["requests"][0], visit=0):
                _refused(partial(ipc_monitor.analyze, root, report), "assigned visit")
            first = item["response"]["deliveries"][0]
            with patch.dict(first, generation=first["generation"] + 1):
                _refused(partial(ipc_monitor.analyze, root, report), "publication")
            with patch.dict(item["slots"]["deliveries"][0], reclaimed_order=first["tail_order"]):
                changed = ipc_monitor.analyze(root, report)
                ensure(not changed["passed"] and changed["placements"][name]["requests"][0]["illegal_edge"],
                       "ambiguous reclamation and tail order")
        with patch.dict(report["trial"], response_budget_ticks=1):
            ensure("late" in _run(*args[:-1], "1", status=1), "late response hidden by trial summary")
        with patch.dict(report, within_trial_limits=False):
            ensure("FAIL" in _run(*args, status=1), "masked underlying trial failure")
    with patch.object(runner, "analyze_retained_captures", side_effect=ValueError("incomplete observations")):
        bad = json.loads(_run(*args, "--json", status=2), object_pairs_hook=unique_object)
        ensure(bad["verdict"] == "malformed" and "placements" not in bad, "invalid replay produced verdicts")


def cases() -> list[Case]:
    return [
        Case("distinguish illegal, missed, stalled and incomplete request histories", _prefixes),
        Case("monitor both retained copy placements and preserve trial findings", _replay),
    ]
