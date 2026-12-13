# SPDX-License-Identifier: Apache-2.0
"""Compare observed allocation churn with declared sweep and quarantine budgets."""

import argparse
import json
import sys
from pathlib import Path

from vos.allocation_churn import SCOPE, analyze, expected_identity, project_scalar
from vos.jsonc import Json
from vos.receipts import file_digests
from vos.roster_measurement import read_inputs


def _project_scalar(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog="run.py allocation-churn --project-scalar",
        description="Project a completed scalar retirement and independently supplied allocator/sweep observations.",
    )
    parser.add_argument("evidence", type=Path, help="independent expected case and ledger digests")
    parser.add_argument("--case", type=Path, required=True, help="scalar target case JSON")
    parser.add_argument("--ledger", type=Path, required=True, help="allocator and sweep observation ledger")
    args = parser.parse_args(argv)
    try:
        report = project_scalar(args.evidence.read_bytes(), args.case.read_bytes(), args.ledger.read_bytes())
        rendered = json.dumps(report, indent=2)
    except (OSError, TypeError, ValueError, RecursionError) as error:
        reason = str(error).encode("ascii", errors="backslashreplace").decode("ascii")
        print(f"FAIL allocation-churn scalar projection: {reason}", file=sys.stderr)
        return 2
    print(rendered)
    return 0


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv
    if args_list[:1] == ["--project-scalar"]:
        return _project_scalar(args_list[1:])
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py allocation-churn", description=__doc__,
                                     epilog="Use --project-scalar --help to project one bounded retirement.")
    parser.add_argument("capture", type=Path, help="complete observation capture JSON")
    parser.add_argument("--expected-identity", required=True, type=Path,
                        help="independently supplied roster, image, composition and capture identities")
    parser.add_argument("--json", action="store_true", help="emit exact measurements and identities")
    args = parser.parse_args(args_list)
    root = Path(__file__).resolve().parents[3]
    report: dict[str, Json] = {"scope": SCOPE, "milestone_acceptance": "open"}
    try:
        report["sources_sha256"] = dict(file_digests(root, (
            "tools/vos/allocation_churn.py", "tools/vos/cli/allocation_churn.py",
            "tools/vos/jsonutil.py", "tools/vos/roster_measurement.py",
            "docs/implementation/contracts/roster-measurement.md",
        )))
        inputs = read_inputs((("capture", args.capture), ("expected_identity", args.expected_identity)),
                             report.__setitem__)
        expected = expected_identity(inputs["expected_identity"])
        measured = analyze(inputs["capture"], expected)
        # A decoded expectation is not yet a matched capture identity. Publish
        # this only after analysis validates the capture and all of its fields.
        report["identity"] = measured["identity"]
        # Individually decodable integers can produce an exact sum or rate that
        # exceeds this interpreter's decimal conversion limit. Refuse before
        # emitting a success line or adding unrenderable measurements to output.
        try:
            rendered = json.dumps({**report, **measured}, indent=2)
        except ValueError as err:
            raise ValueError(f"exact measurement report cannot be encoded as JSON: {err}") from err
        report.update(measured)
        code = 0 if bool(report["within_declared_limits"]) else 1
    except (OSError, TypeError, ValueError) as err:
        report["error"] = str(err)
        code = 2
        rendered = json.dumps(report, indent=2)
    if args.json:
        print(rendered)
    else:
        reason = (report["error"] if "error" in report else
                  "within declared limits" if code == 0 else report["findings"])
        # Keep free-form diagnostics as printable as the JSON fields below,
        # including when Windows redirects stdout through a legacy code page.
        reason_text = str(reason).encode("ascii", errors="backslashreplace").decode("ascii")
        print(f"{'ok' if code == 0 else 'FAIL'} allocation-churn: {reason_text}")
        if "totals" in report:
            print(f"  measurements: {json.dumps(report['totals'], sort_keys=True)}")
            print(f"  domains: {json.dumps(report['domains'], sort_keys=True)}")
        for field in ("identity", "capture_sha256", "expected_identity_sha256", "sources_sha256"):
            if field in report:
                print(f"  {field}: {json.dumps(report[field], sort_keys=True)}")
        print(f"  {SCOPE}")
    return code
