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
    ensure(set(fixtures) == {"accepted", "rejected", "fractional_number", "domain_fallback", "integral_float",
                             "property_names", "array_positions",
                             "conversion_fallback", "schema_fallback", "decimal_multiple", "diagnostic_fallback"},
           "missing comparison case")
    for name, (bound, value) in fixtures.items():
        benchmark._check_case(name, bound, value)
    bound, value = fixtures["rejected"]
    try:
        benchmark._check_case("accepted", bound, value)
    except RuntimeError as exc:
        ensure("used rejected" in str(exc), "route mismatch must identify the actual path")
    else:
        raise AssertionError("a mislabeled comparison was accepted")
    errors = list(bound.adapter.findings(value))
    ensure([e.json_path for e in errors] == ["$.names[1]", "$.names[2]", "$.count"],
           "rejection must retain local reference and sibling error order")
    with patch.object(type(bound.adapter), "findings", return_value=reversed(errors)):
        try:
            benchmark._check_case("rejected", bound, value)
        except RuntimeError as exc:
            ensure("diagnostics" in str(exc), "changed diagnostic order must refuse comparison")
        else:
            raise AssertionError("changed diagnostic order was accepted")
    with patch.object(type(bound.adapter), "findings", return_value=bound.oracle.iter_errors(value)):
        try:
            benchmark._check_case("rejected", bound, value)
        except RuntimeError as exc:
            ensure("used diagnostic_fallback" in str(exc), "a Python replay must be observable")
        else:
            raise AssertionError("a Python replay was classified as a native rejection")


def _integer_oracle() -> None:
    bound, value = benchmark._fixtures()["integral_float"]
    with patch.object(type(bound.adapter), "findings", return_value=iter(())):
        ensure([e.json_path for e in bound.oracle.iter_errors(value)] == ["$.count"],
               "independent oracle must reject a float in an integer field")
        try:
            benchmark._check_case("integral_float", bound, value)
        except RuntimeError as exc:
            ensure("diagnostics" in str(exc), "a different verdict must refuse comparison")
        else:
            raise AssertionError("adapter acceptance of an integral float was ignored")
    bound, value = benchmark._fixtures()["rejected"]
    with patch.object(type(bound.adapter), "is_valid", return_value=True):
        try:
            benchmark._check_case("rejected", bound, value)
        except RuntimeError as exc:
            ensure("boolean verdict" in str(exc), "wrong native decision must refuse comparison")
        else:
            raise AssertionError("a wrong boolean verdict escaped through correct diagnostics")


def cases() -> list[Case]:
    return [Case("schema timing is hosted only", _hosted_only),
            Case("schema comparison routes and ordered errors", _routes),
            Case("independent strict integer oracle", _integer_oracle)]
