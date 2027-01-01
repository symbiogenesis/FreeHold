# SPDX-License-Identifier: Apache-2.0
"""Check [offline IPC views](../vos/ipc_timeline.py) against the retained copy observations."""

import io
import json
import tempfile
from contextlib import redirect_stdout
from copy import deepcopy
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import copy_installed_measurement, copy_recovery_measurement, ipc_timeline
from vos.cli import ring_measurement
from vos.jsonutil import unique_object

_ROOT = TOOLS.parent


def _run(*args: str, status: int = 0) -> str:
    with redirect_stdout(io.StringIO()) as output:
        result = ring_measurement.main(list(args))
    ensure(result == status, f"expected exit {status}, got {result}: {output.getvalue()}")
    return output.getvalue()


def _recovery() -> None:
    text = _run("--replay-recovery", "--timeline", "--json")
    view = json.loads(text, object_pairs_hook=unique_object)
    interrupted, fresh = view["requests"]
    ensure(view["position_unit"] == "instruction order" and view["milestone_acceptance"] == "open"
           and "payload" not in text and "delivered_byte" not in text, "incorrect data or scope")
    ensure([(row["ring"], row["session"], row["request_id"], row["generation"], row["publication"],
             row["operation"]) for row in view["requests"]] ==
           [("copy", 11, 7, 1, 13007652, "read_extent"), ("copy", 11, 7, 2, 38898326, "read_extent")],
           "request number reuse conflated two generations")
    events = [event for row in view["requests"] for event in row["events"]]
    orders = [event["position"] for event in events]
    ensure(orders == sorted(set(orders)), "observations not in trace order")
    expected = {21005892: "acknowledged retirement", 38632873: "restarted", 38895330: "peer_restarted",
                39157843: "old descriptor refused", 39157973: "delayed reply refused", 39160127: "notification",
                39160646: "terminal store", 39161388: "delivered", 39161526: "duplicate delivery refused"}
    ensure({event["position"]: event["event"] for event in events if event["position"] in expected} == expected,
           "reported events do not match the client, service and retirement evidence")
    ensure("notification" in interrupted["unobserved"] and not fresh["unobserved"],
           "unobserved notification reported as a refusal")
    ensure(ipc_timeline.compare(view, text.encode())["first_difference"] is None, "equal timelines differ")
    for number in range(len(fresh["events"])):
        baseline = deepcopy(view)
        del baseline["requests"][1]["events"][number]
        result = ipc_timeline.compare(view, json.dumps(baseline).encode())
        ensure(result["first_difference"] == {"request": 2, "event": number + 1, "observed": fresh["events"][number]},
               "missing observation not localized")
    for key, value in (("ring", "another"), ("session", 0), ("generation", interrupted["generation"]),
                       ("request_id", 0), ("publication", interrupted["publication"]), ("operation", None)):
        baseline = deepcopy(view)
        baseline["requests"][1][key] = value
        result = ipc_timeline.compare(view, json.dumps(baseline).encode())
        ensure(result["first_difference"] == {"request": 2, "field": key}, f"missed changed {key}")
    _malformed(view)


def _malformed(view: dict[str, Any]) -> None:
    baseline = deepcopy(view)
    baseline["requests"][0]["generation"] = 3
    fresh = baseline["requests"][1]
    compare = partial(ipc_timeline.compare, view)
    for key, value in (("session", False), ("generation", 0), ("request_id", 1 << 32),
                       ("ring", []), ("publication", -1), ("operation", False),
                       ("unobserved", None), ("unobserved", [True]), ("events", [])):
        with patch.dict(fresh, {key: value}):
            _refused(partial(compare, json.dumps(baseline).encode()), key)
    with patch.dict(fresh["events"][-1], position=True):
        _refused(partial(compare, json.dumps(baseline).encode()), "position")
    baseline["requests"].append(None)
    _refused(partial(compare, json.dumps(baseline).encode()), "baseline request")


def _installed() -> None:
    report = copy_installed_measurement.analyze(_ROOT)
    command = ["--replay-installed", "--timeline"]
    with patch.object(copy_installed_measurement, "analyze", return_value=report):
        text = _run(*command, "--json")
        view = json.loads(text, object_pairs_hook=unique_object)
        request, = view["requests"]
        ensure(request["session"] is None and request["operation"] == "read_extent"
               and request["publication"] == 334 and view["position_unit"] == "public effect number"
               and "notification" in request["unobserved"] and "delivered_byte" not in text,
               "overstated installed evidence")
        ensure([(event["event"], event["position"]) for event in request["events"]] ==
               [("published", 334), ("no wake requested", 337), ("terminal store", 347)],
               "installed public effect sequence differs")
        with tempfile.TemporaryDirectory(prefix="vos-timeline-") as directory:
            baseline = Path(directory) / "baseline.json"
            baseline.write_bytes(text.encode())
            args = [*command, "--compare", str(baseline)]
            same = _run(*args)
            ensure("observations match" in same and "session unobserved" in same, "equal comparison failed")
            request["events"].reverse()
            baseline.write_bytes(json.dumps(view).encode())
            changed = _run(*args, status=1)
            ensure("first difference in request #1 at event 1" in changed, "missed reordered events")
            baseline.write_bytes(b'{"requests":[],"requests":[]}')
            malformed = json.loads(_run(*args, "--json", status=2), object_pairs_hook=unique_object)
            ensure(malformed["verdict"] == "malformed" and "requests" not in malformed, "malformed baseline accepted")
    _refused(partial(ipc_timeline.project, _ROOT, {**report, "declaration_sha256": "0" * 64}, installed=True),
             "captured interface")


def _refusals() -> None:
    for mode, reader in (("recovery", copy_recovery_measurement), ("installed", copy_installed_measurement)):
        with patch.object(reader, "analyze", side_effect=ValueError("incomplete observations")):
            text = _run(f"--replay-{mode}", "--timeline", "--json", status=2)
            result: dict[str, Any] = json.loads(text, object_pairs_hook=unique_object)
            ensure(result["verdict"] == "malformed" and result["reason"] == "incomplete observations"
                   and "requests" not in result, "published partial observations after analyzer refusal")


def cases() -> list[Case]:
    return [
        Case("recover both generations and localize each missing observation", _recovery),
        Case("distinguish installed wake decisions, reordered events and absent evidence", _installed),
        Case("retain the original analyzer refusal on incomplete observations", _refusals),
    ]
