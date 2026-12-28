# SPDX-License-Identifier: Apache-2.0
"""Compare the bound schema adapter and its Python oracle on GitHub Actions."""

import argparse
import json
import os
import platform
import sys
import time
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from statistics import median
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ci import paired_benchmark
from vos.schema import _compiled_authored_schema
from vos.schema_diagnostics import Finding

if TYPE_CHECKING:
    from jsonschema.protocols import Validator as PythonValidator

    from vos.schema import Validator

_REPETITIONS = 6
_CALLS = 2000


@dataclass(frozen=True, slots=True)
class _Validators:
    adapter: Validator
    oracle: PythonValidator


def _bind(schema: dict[str, object]) -> _Validators:
    """Bind an independent offline oracle with the original exact integer policy."""
    from jsonschema import Draft202012Validator, validators
    from referencing import Registry

    checker = Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _checker, value: type(value) is int)
    oracle = validators.extend(Draft202012Validator, type_checker=checker)
    oracle.check_schema(schema)
    return _Validators(_compiled_authored_schema(json.dumps(schema)),
                       oracle(schema, registry=Registry()))


def _fixtures() -> dict[str, tuple[_Validators, object]]:
    schema: dict[str, object] = {
        "type": "object",
        "$defs": {"name": {"type": "string", "pattern": "^[a-z]+$"}},
        "properties": {
            "names": {"type": "array", "items": {"$ref": "#/$defs/name"}},
            "score": {"type": "number"},
            "count": {"type": "integer"},
            "note": {"type": "string", "not": {"const": "reserved"}},
        },
        "required": ["names", "score", "count", "note"],
    }
    bound = _bind(schema)
    decimal = _bind({"multipleOf": 0.1})
    names = _bind({"required": ["missing"], "propertyNames": {"pattern": "^z"}})
    arrays = _bind({"contains": {"type": "integer"}, "minContains": 2, "unevaluatedItems": False})
    overlap = _bind({"additionalProperties": False, "unevaluatedProperties": False})
    fallback = _bind(schema | {"patternProperties": {"^note$": {"type": "string"}}})
    value = {"names": ["alpha", "beta", "gamma"], "score": 3, "count": 3, "note": "text"}
    return {
        "accepted": (bound, value),
        "rejected": (bound, value | {"names": ["alpha", "B", 3], "count": False}),
        "fractional_number": (bound, value | {"score": 3.5}),
        "domain_fallback": (bound, value | {"score": float("inf")}),
        "integral_float": (bound, value | {"count": 3.0}),
        "decimal_multiple": (decimal, 0.3),
        "property_names": (names, {"other": 3, "another": 4}),
        "array_positions": (arrays, [1, "other", False]),
        "diagnostic_fallback": (overlap, {"other": 3}),
        "conversion_fallback": (bound, value | {"note": "\ud800"}),
        "schema_fallback": (fallback, value),
    }


def _check_case(name: str, bound: _Validators, value: object) -> None:
    """Require the named route and the same ordered diagnostics before timing."""
    compiled = bound.adapter._engine(value)
    if bound.adapter._compiled is None:
        route = "schema_fallback"
    elif compiled is None:
        route = "domain_fallback"
    else:
        try:
            route = "accepted" if compiled.is_valid(value) else "rejected"
        except UnicodeEncodeError:
            route = "conversion_fallback"
    findings = list(bound.adapter.findings(value))
    if route == "rejected" and any(not isinstance(e, Finding) for e in findings):
        route = "diagnostic_fallback"
    expected = {"integral_float": "rejected", "decimal_multiple": "rejected", "fractional_number": "accepted",
                "property_names": "rejected", "array_positions": "rejected"}
    if route != expected.get(name, name):
        raise RuntimeError(f"{name} used {route}")
    oracle = [(e.json_path, e.message) for e in bound.oracle.iter_errors(value)]
    actual = [(e.json_path, e.message) for e in findings]
    if actual != oracle or bool(oracle) != (route in {"rejected", "diagnostic_fallback"}):
        raise RuntimeError(f"{name} has unexpected diagnostics: {actual!r} vs {oracle!r}")
    if bound.adapter.is_valid(value) != (not oracle):
        raise RuntimeError(f"{name} boolean verdict disagrees with the Python oracle")


def _compare(bound: _Validators, value: object) -> dict[str, object]:
    engines = {"baseline": bound.oracle.iter_errors, "candidate": bound.adapter.findings}
    samples: dict[str, list[float]] = {key: [] for key in engines}
    for iteration in range(_REPETITIONS):
        for key in paired_benchmark.paired_order(iteration):
            validate = engines[key]
            start = time.perf_counter_ns()
            for _ in range(_CALLS):
                list(validate(value))
            samples[key].append((time.perf_counter_ns() - start) / _CALLS)
    return {label: {"ns_per_call": samples[key], "median_ns_per_call": median(samples[key])}
            for key, label in (("baseline", "python"), ("candidate", "adapter"))}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error("schema measurements run only on GitHub Actions")
    root = Path(__file__).resolve().parents[2]
    paired_benchmark.verify_unchanged_checkout(root, args.revision)
    fixtures = _fixtures()
    for name, (bound, value) in fixtures.items():
        _check_case(name, bound, value)
    results = {name: _compare(bound, value) for name, (bound, value) in fixtures.items()}
    paired_benchmark.verify_unchanged_checkout(root, args.revision)
    report = {
        "revision": args.revision, "command": sys.orig_argv, "python": sys.version,
        "platform": platform.platform(), "workers": 1, "repetitions": _REPETITIONS,
        "calls_per_sample": _CALLS, "jsonschema": version("jsonschema"),
        "jsonschema-rs": version("jsonschema-rs"), "cases": results,
    }
    paired_benchmark.write_json_atomic(args.output, report)
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
