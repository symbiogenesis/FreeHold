# SPDX-License-Identifier: Apache-2.0
"""Untimed route and diagnostic controls for the hosted schema comparison."""

import io
import os
from contextlib import redirect_stderr
from unittest.mock import patch

from ci import schema_benchmark as benchmark
from tests.harness import Case, ensure


def _hosted_only() -> None:
    with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}), redirect_stderr(io.StringIO()):
        try:
            benchmark.main(["--revision", "a" * 40, "--output", "unused.json"])
        except SystemExit as exc:
            ensure(exc.code == 2, "local timing must be refused before measuring")
        else:
            raise AssertionError("local schema timing was accepted")


def _routes() -> None:
    fixtures = benchmark._fixtures()
    ensure(set(fixtures) == {"accepted", "rejected", "domain_fallback",
                             "conversion_fallback", "schema_fallback"}, "missing comparison case")
    for name, (bound, value) in fixtures.items():
        benchmark._check_case(name, bound, value)
    bound, value = fixtures["rejected"]
    try:
        benchmark._check_case("accepted", bound, value)
    except RuntimeError as exc:
        ensure("used rejected" in str(exc), "route mismatch must identify the actual path")
    else:
        raise AssertionError("a mislabeled comparison was accepted")
    errors = list(bound.iter_errors(value))
    ensure(len(errors) == 2, "rejection fixture must exercise diagnostic order")
    with patch.object(type(bound), "iter_errors", return_value=reversed(errors)):
        try:
            benchmark._check_case("rejected", bound, value)
        except RuntimeError as exc:
            ensure("diagnostics" in str(exc), "changed diagnostic order must refuse comparison")
        else:
            raise AssertionError("changed diagnostic order was accepted")


def cases() -> list[Case]:
    return [Case("schema timing is hosted only", _hosted_only),
            Case("schema comparison routes and ordered errors", _routes)]
