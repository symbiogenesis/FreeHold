# SPDX-License-Identifier: Apache-2.0
"""Generate isolated end-of-burst observations and vary the last request."""

import copy
import json
import tempfile
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from typing import Any

from tests.harness import Case, ensure
from tests.test_ring_measurement import _blob, _fixture, _hash, _request, _run
from vos import ring_bursts
from vos.cli import ring_measurement as cli


def _matrix(batch: int) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    capture, _ = _fixture()
    ring = capture["rings"][0]
    key = ring["ring_id"]
    request = _request(capture)
    activations, bursts = [], []
    ring["activations"] = activations
    capture["window"]["end_tick"] = 200
    for count in sorted({1, max(1, batch - 1)}):
        for side in range(3):
            for withheld in (False, True):
                start = len(bursts) * 12
                ids = [str(i) for i in range(count)]
                events = [{"tick": start + 1, "kind": "arm"}, {"tick": start + 3, "kind": "recheck"}]
                if not withheld:
                    events.append({"tick": start, "kind": "credit"})
                events.append({"tick": start + 5, "kind": "hint"})
                for kind, tick in (("publish", side * 2), ("service", 6), ("complete", 9)):
                    events.extend({"tick": start + tick, "kind": kind, "request_id": identifier}
                                  for identifier in ids)
                events.sort(key=lambda event: event["tick"])
                bursts.append({"withhold_credits": withheld, "events": events})
                activations.append({"tick": start + 6, "queue_high_water": count, "notifications": 1,
                                    "activation_overhead_cost": 1, "requests": [request] * count})
    identity = _hash(_blob(capture))
    plan = {"capture_sha256": identity, "rings": {key: {"batch_size": batch, "bound_ticks": 9,
                                                       "allow_failure": False}}}
    return capture, plan, {"capture_sha256": identity, "complete": True, "rings": {key: bursts}}


def _campaign() -> None:
    for batch in (1, 2, 8):
        capture, plan, evidence = _matrix(batch)
        result = _run(capture, capture["identity"])
        key = result.rings[0].ring_id
        observation = _blob(evidence)
        bound = _blob({**plan, "bursts_sha256": _hash(observation)})
        report = ring_bursts.analyze(result, bound, observation)
        ensure(report["bursts_sha256"] == _hash(observation), "lost observation binding")
        try:
            ring_bursts.analyze(result, bound, observation + b" ")
        except ValueError as error:
            ensure("does not bind" in str(error), str(error))
        else:
            raise AssertionError("accepted changed evidence bytes")
        evidence["rings"][key][0]["events"][-1]["kind"] = "fail"
        plan["rings"][key]["allow_failure"] = True
        observation = _blob(evidence)
        ring_bursts.analyze(result, _blob({**plan, "bursts_sha256": _hash(observation)}), observation)


def _refusals() -> None:
    capture, plan, evidence = _matrix(8)
    result = _run(capture, capture["identity"])
    key = result.rings[0].ring_id
    for change, reason in (("pending", "pending"), ("late", "exceeded progress"), ("extra", "arrival"),
                           ("duplicate", "repeated terminal"), ("unplanned", "undeclared failure"),
                           ("hint", "coalesced"), ("credits", "credit"), ("gap", "missing burst"),
                           ("drain", "charged activation"), ("boolean", "integer")):
        altered = copy.deepcopy(evidence)
        bursts = altered["rings"][key]
        events = bursts[7]["events"]
        if change == "pending":
            events.pop()
        elif change == "late":
            events[-1]["tick"] += 1
        elif change == "extra":
            events.append({**events[-1], "kind": "publish", "request_id": "more"})
        elif change == "duplicate":
            events[-1]["request_id"] = events[-2]["request_id"]
        elif change == "unplanned":
            events[-1]["kind"] = "fail"
        elif change == "hint":
            events.remove(next(event for event in events if event["kind"] == "hint"))
        elif change == "credits":
            events.append({"kind": "credit", "tick": events[-1]["tick"]})
        elif change == "gap":
            bursts.pop()
        elif change == "drain":
            for event in events:
                if event["kind"] == "service":
                    event["tick"] += 1
        else:
            events[-1]["tick"] = True
        observation = _blob(altered)
        try:
            ring_bursts.analyze(result, _blob({**plan, "bursts_sha256": _hash(observation)}), observation)
        except ValueError as error:
            ensure(reason in str(error), f"{change} refused for unrelated reason {error}")
        else:
            raise AssertionError(f"accepted {change}")


def _cli() -> None:
    capture, plan, evidence = _matrix(8)
    with tempfile.TemporaryDirectory(prefix="ring-bursts-") as directory:
        base = Path(directory)
        for name, content in (("capture", capture), ("observed", evidence),
                              ("expected", {**capture["identity"], "capture_sha256": plan["capture_sha256"]}),
                              ("policy", {**plan, "bursts_sha256": _hash(_blob(evidence))})):
            (base / name).write_bytes(_blob(content))
        args = [str(base / "capture"), "--expected-identity", str(base / "expected"),
                "--policy", str(base / "policy"), "--bursts", str(base / "observed"), "--json"]
        for changed in (False, True):
            if changed:
                (base / "observed").write_bytes(_blob(evidence) + b" ")
            out = StringIO()
            with redirect_stdout(out):
                status = cli.main(args)
            report = json.loads(out.getvalue())
            ensure(status == (2 if changed else 0) and report["milestone_acceptance"] == "open",
                   "progress cannot confer target acceptance")
            ensure("tools/vos/ring_bursts.py" in report["sources_sha256"], "lost analyzer identity")
            if changed:
                ensure(report["bursts_sha256"] == _hash((base / "observed").read_bytes()),
                       "lost malformed input identity")
            else:
                ensure(report["progress"]["rings"]["fixture-ring"]["longest_ticks"] == 9, "wrong elapsed ticks")


def cases() -> list[Case]:
    return [Case("ring-bursts-matched-bounds-and-credit-withholding", _campaign),
            Case("ring-bursts-pending-late-and-substituted-events", _refusals),
            Case("ring-bursts-cli-bindings", _cli)]
