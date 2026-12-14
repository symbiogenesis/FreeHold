# SPDX-License-Identifier: Apache-2.0
"""Compare all protected packet effects even when the displayed fingerprints agree."""

import gzip
import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import holdfast_pin, holdfast_readiness, trace
from vos.corpus import find_root
from vos.retained_evidence import read_record

_BUNDLE = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-6bd3175-20261213"


def _protected_traces() -> None:
    report = json.loads(read_record(_BUNDLE / "protected-entry-report.json"))
    verified = {"revision": report["producer_revision"], "target_tools": {}}
    expected = holdfast_readiness._packet_identities(verified, report, {}, _BUNDLE, retained=True)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for name, case in report["cases"].items():
            raw = gzip.decompress(read_record(_BUNDLE / f"{name}.sail.log.gz"))
            # A changed launcher diagnostic is outside the normalized trace.
            data = b"portable replay\n" + raw
            (directory / f"{name}.sail.log").write_bytes(data)
            case["log_sha256"] = hashlib.sha256(data).hexdigest()

        actual = holdfast_readiness._packet_identities(verified, report, {}, directory, retained=False)
        ensure(actual == expected, "non-trace output changed protected packet identity")
        for name, case in report["cases"].items():
            path = directory / f"{name}.sail.log"
            original = path.read_bytes()
            changed = original.replace(b"X 4 1 C800000000000000", b"X 4 0 C800000000000000", 1)
            ensure(original != changed, f"missing {name} tag control")
            path.write_bytes(changed)
            try:
                holdfast_readiness._packet_identities(verified, report, {}, directory, retained=False)
            except holdfast_readiness.ReadinessError as exc:
                ensure(f"{name} Sail log digest" in str(exc), str(exc))
            else:
                raise AssertionError(f"accepted stale {name} log digest")
            case["log_sha256"] = hashlib.sha256(changed).hexdigest()
            with patch.object(trace, "digest", side_effect=[report["cases"][key]["normalized_trace_digest"]
                                                           for key in ("overlap", "short", "truncated")]):
                actual = holdfast_readiness._packet_identities(verified, report, {}, directory, retained=False)
            ensure(actual["cases"][name]["normalized_trace_sha256"] != expected["cases"][name]["normalized_trace_sha256"],
                   f"matching short digest hid the changed {name} tag")
            path.write_bytes(original)
            case["log_sha256"] = hashlib.sha256(original).hexdigest()


def cases() -> list[Case]:
    return [Case("holdfast-protected-trace-identities", _protected_traces)]
