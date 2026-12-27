# SPDX-License-Identifier: Apache-2.0
"""Controls for [simultaneous roster observations](../../docs/implementation/contracts/roster-measurement.md#shared-capture-boundary)."""

import json
import tempfile
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from typing import Any

from tests.harness import Case, ensure
from tests.test_allocation_churn import _capture
from tests.test_ring_measurement import _fixture
from vos.cli import ring_measurement
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes


def _run(churn: dict[str, Any], queue: dict[str, Any], *, stale: bool = False,
         missing: bool = False, text: bool = False) -> tuple[int, dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="roster-pair-") as work:
        base = Path(work)
        paths: list[str] = []
        hashes = {}
        for name, body in (("capture", queue), ("allocation_capture", churn)):
            stem = name.removesuffix("capture")
            capture = base / name
            expected = base / f"{stem}expected_identity"
            raw = b"\n" + json.dumps(body).encode() + b"\n"
            record = json.dumps({**body["identity"], "capture_sha256": digest_bytes(raw)}).encode()
            if stem and stale:
                raw += b" "
            if not stem or not missing:
                capture.write_bytes(raw)
                hashes[f"{name}_sha256"] = digest_bytes(raw)
            expected.write_bytes(record)
            hashes[f"{stem}expected_identity_sha256"] = digest_bytes(record)
            if stem:
                paths.append("--allocation-capture")
            paths.extend([str(capture), f"--{stem.replace('_', '-')}expected-identity", str(expected)])
        with redirect_stdout(StringIO()) as stream:
            code = ring_measurement.main(paths if text else [*paths, "--json"])
        output = stream.getvalue()
        if text:
            return code, {"text": output}
        report = json.loads(output, object_pairs_hook=unique_object)
        ensure(all(report[key] == digest for key, digest in hashes.items()), "missing raw-byte evidence")
        ensure("tools/vos/allocation_churn.py" in report["sources_sha256"]
               and report["milestone_acceptance"] == "open", "incomplete or promoted evidence")
        if code == 2:
            ensure(report["verdict"] == "malformed" and {"rings", "allocation", "identity"}.isdisjoint(report),
                   "joined refusal published partial observations")
        return code, report


def _accounting() -> None:
    for ring_failure, churn_failure in ((False, False), (True, False), (False, True), (True, True)):
        churn = _capture()
        queue, _ = _fixture()
        churn["window"] = queue["window"]
        if ring_failure:
            queue["rings"][0]["activations"][0]["activation_overhead_cost"] = 10**8
        if churn_failure:
            churn["domains"][0]["quarantine_capacity_bytes"] -= 1
        code, report = _run(churn, queue)
        ensure(code == int(ring_failure or churn_failure) and report["verdict"] == (
            "exceeds_limits" if code else "within_limits"), "wrong combined decision")
        ensure(report["ring_verdict"] == ("exceeds_limits" if ring_failure else "within_limits")
               and report["allocation"]["within_declared_limits"] is not churn_failure,
               "one measurement concealed another verdict")
        status, rendered = _run(churn, queue, text=True)
        ensure(code == status and ("FAIL ring-measurement" in rendered["text"]) == ring_failure
               and ("FAIL allocation-churn" in rendered["text"]) == churn_failure,
               "text report lost one measurement decision")


def _bindings() -> None:
    queue, _ = _fixture()
    for field in ("roster_revision", "image_sha256", "composition_sha256", "tick_hz", "end_tick",
                  "stale", "missing", "incomplete", "shape"):
        churn = _capture()
        churn["window"] = queue["window"].copy()
        if field in churn["identity"]:
            churn["identity"][field] = "d" * len(churn["identity"][field])
        elif field in churn["window"]:
            churn["window"][field] += 10
        elif field == "incomplete":
            churn["complete"] = False
        elif field == "shape":
            churn["domains"] = {}
        code, report = _run(churn, queue, stale=field == "stale", missing=field == "missing")
        ensure(code == 2, f"shared command accepted {field}")
        if field in churn["identity"]:
            ensure(f"differ at {field}" in report["reason"], "expected two valid but mismatched identities")
        elif field in churn["window"]:
            ensure("different observation windows" in report["reason"], "expected two valid but different windows")


def cases() -> list[Case]:
    return [
        Case("joint allocation and queue reports preserve all four limit decisions", _accounting),
        Case("rehashed identity or window drift and incomplete allocation captures refuse", _bindings),
    ]
