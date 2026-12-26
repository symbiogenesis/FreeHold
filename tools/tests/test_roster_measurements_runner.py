# SPDX-License-Identifier: Apache-2.0
"""Tests for integrated M7.2/M7.3b capture analysis in [roster_measurements_runner.py](../vos/roster_measurements_runner.py)."""

from vos import roster_measurements_runner as runner

from tests.harness import TOOLS, Case, ensure

_ROOT = TOOLS.parent


def _retained_analysis() -> None:
    report = runner.analyze_retained_captures(_ROOT)
    ensure(report["full_roster"] is False, "must remain partial")
    ensure(report["production_admission"] is False, "must remain false")
    ensure(report["allocation_churn_swept_bytes"] == 16512, f"unexpected swept bytes: {report}")
    ensure(set(report["placements"]) == {"lower", "upper"}, "missing placements")
    refused = runner.verify_tamper_refusals(_ROOT)
    ensure(set(refused) == {"stale_capture_digest", "incomplete_retirement_order"}, f"refusals: {refused}")


def cases() -> list[Case]:
    return [
        Case("roster_measurements_retained_analysis", _retained_analysis),
    ]
