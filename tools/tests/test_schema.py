# SPDX-License-Identifier: Apache-2.0
"""Strict integer boundaries, schema policy and lightweight import behavior."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from jsonschema.exceptions import SchemaError, ValidationError
from referencing.exceptions import Unresolvable

from tests.harness import Case, ensure, run_generated
from vos import corpus
from vos.schema import (
    _compiled_authored_schema,
    _compiled_validator,
    _domain,
    _python_validator,
    config_errors,
    strict_integer_validator,
    validate,
)
from vos.schema_diagnostics import Finding


def _integer_values() -> None:
    validator = strict_integer_validator({
        "type": "object", "properties": {
            "items": {"type": "array", "items": {"type": "integer"}},
            "enabled": {"type": "boolean"}}, "required": ["items", "enabled"]},
        check_schema=True)
    # Generate related integer and float spellings through the real JSON decoder.
    spellings = ["true", "false", "null", '"1"', "[]", "{}"]
    for number in range(-3, 4):
        spellings.extend((str(number), f"{number}.0", f"{number}.5", f"{number}e0"))
    spellings.extend((str(2 ** 128), str(-(2 ** 128))))
    for spelling in spellings:
        value = json.loads(spelling)
        errors = list(validator.findings({"items": [0, value], "enabled": True}))
        expected = spelling.lstrip("-").isdigit()
        ensure(bool(errors) != expected, f"wrong strict-integer decision for {spelling}")
        if errors:
            ensure(errors[0].json_path == "$.items[1]", "nested diagnostic path changed")
    ensure(not validator.is_valid({"items": [1], "enabled": 1}),
           "integer policy must preserve boolean validation")


def _caller_schema_policy() -> None:
    invalid = {"properties": {"unused": {"type": "invented-type"}}}
    ensure(strict_integer_validator(invalid).is_valid({}),
           "an unused subschema was checked without the caller requesting it")
    try:
        strict_integer_validator(invalid, check_schema=True)
    except SchemaError:
        pass
    else:
        raise AssertionError("requested schema self-validation was skipped")
    # Constants are a caller-owned policy: JSON Schema equates 1 and 1.0 here.
    ensure(strict_integer_validator({"const": 1}).is_valid(1.0),
           "integer consolidation changed const semantics")
    ensure(strict_integer_validator(True).is_valid(None), "true schema changed")
    ensure(not strict_integer_validator(False).is_valid(None), "false schema changed")
    errors = list(strict_integer_validator({
        "properties": {"second": {"type": "integer"}, "first": {"type": "integer"}}
    }).findings({"first": False, "second": 1.0}))
    ensure([(error.json_path, error.message) for error in errors] == [
        ("$.second", "1.0 is not of type 'integer'"),
        ("$.first", "False is not of type 'integer'"),
    ], "caller schema diagnostics or order changed")


def _lazy_import() -> None:
    done = subprocess.run(
        [sys.executable, "-c", "import sys; import vos.schema; "
         "raise SystemExit(any(n.partition('.')[0] in {'jsonschema', 'jsonschema_rs', 'referencing'} "
         "for n in sys.modules))"], capture_output=True, text=True, check=False,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])})
    ensure(done.returncode == 0, f"schema helper eagerly loads jsonschema: {done.stderr}")


def _native_decisions() -> None:
    """Exercise checked, mutable, authored and Sail schemas in a clean interpreter."""
    code = r"""
import json
import sys
import tempfile
import tomllib
from pathlib import Path
from vos import config, devtools, schema

policy = {"$defs": {"name": {"pattern": r"^\w+$"}}, "$ref": "#/$defs/name"}
for owned in (True, False):
    bound = schema.strict_integer_validator(policy, check_schema=True, owned=owned)
    if not bound.is_valid("\u00e9"):
        raise AssertionError("lost local reference or Python regex policy")
    if bound.is_valid("-"):
        raise AssertionError("a native rejection needs no diagnostic retry")
if list(schema.config_errors({"type": "integer"}, 1.0)):
    raise AssertionError("valid whole-valued configuration rejected")
draft4 = {"$schema": "http://json-schema.org/draft-04/schema#", "type": "integer"}
if [e.message for e in schema.config_errors(draft4, 1.0)] != ["1.0 is not of type 'integer'"]:
    raise AssertionError("wrong Draft 4 diagnostic")
if list(schema.strict_integer_validator({"type": "number"}).iter_errors(3.5)):
    raise AssertionError("valid fractional value rejected")
for policy, value, valid in (
    ({"type": ["integer", "null"]}, -0.0, False),
    ({"type": "number"}, 1.0, True),
    ({"const": 1}, 1.0, True),
    ({"not": {"type": "integer"}}, 1.0, True),
    ({"oneOf": [{"type": "integer"}, {"type": "number"}]}, 1.0, True),
    ({"multipleOf": 0.1}, 0.3, False),
    ({"multipleOf": 0.1}, 0.5, True),
):
    checked = schema.strict_integer_validator(policy, check_schema=True)
    if checked.is_valid(value) != valid or bool(list(checked.findings(value))) == valid:
        raise AssertionError(f"wrong native decision on {policy} for {value}")
for name in ("ruff", "ty"):
    settings = tomllib.loads(Path(f"tools/{name}.toml").read_text(encoding="utf-8"))
    schema.validate(Path(f"tools/{name}-config.schema.json"), settings)
schema.validate(Path(devtools.SCHEMA), json.loads(Path(devtools.DATA).read_bytes()))
with tempfile.TemporaryDirectory(prefix="vos-schema-native-") as temporary:
    spec, data = Path(temporary) / "schema.json", Path(temporary) / "data.json"
    data.write_text("{}", encoding="utf-8")
    spec.write_text('{"type":"string","type":"object"}', encoding="utf-8")
    try:
        schema.validate(spec, {})
    except ValueError as error:
        if "duplicate JSON key" not in str(error):
            raise
    else:
        raise AssertionError("duplicate key accepted")
    status, lines = config.validate(spec, data)
    if status != 1 or "duplicate JSON key" not in lines[0]:
        raise AssertionError("duplicate Sail key accepted")
if [error.json_path for error in bound.findings("-")] != ["$"]:
    raise AssertionError("lost referenced pattern finding")
if "jsonschema_rs" not in sys.modules or {"jsonschema", "referencing"}.intersection(sys.modules):
    raise AssertionError("ordinary validation must load only the compiled validator")
errors = list(bound.iter_errors("-"))
if len(errors) != 1 or errors[0].json_path != "$" or "jsonschema" not in sys.modules:
    raise AssertionError("rejection must still produce the compatibility diagnostic")
"""
    root = Path(__file__).resolve().parents[2]
    done = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True,
                          text=True, check=False, env={**os.environ, "PYTHONPATH": str(root / "tools")})
    ensure(done.returncode == 0, f"unexpected validation engine: {done.stderr}")


def _tracked_schemas() -> None:
    """Exercise root constraints of each strict schema against the offline oracle."""
    root = corpus.find_root()
    paths = [name for name in corpus.read_index(root).files
             if name.endswith(".schema.json") and not name.startswith("tools/cyclonedx/")]
    ensure("tools/development-tools.schema.json" in paths, "empty strict schema selection")
    for path in paths:
        text = (root / path).read_text(encoding="utf-8")
        oracle = _python_validator(json.loads(text))
        candidate = _compiled_authored_schema(text)
        ensure(candidate._compiled is not None, f"{path} no longer compiles")
        for value in (None, False, 1, 1.0, "x", [], {}, {"count": 1, "bad": True}):
            expected = [(tuple(e.absolute_path), e.json_path, e.message)
                        for e in oracle.iter_errors(value)]
            findings = list(candidate.findings(value))
            ensure(all(isinstance(f, Finding) for f in findings)
                   and [(tuple(f.absolute_path), f.json_path, f.message) for f in findings] == expected
                   and candidate.is_valid(value) == (not expected),
                   f"{path} diverged or needed Python on {value!r}")


def _nested_readers() -> None:
    """Require the compiled route on real owners with several interacting failures."""
    root = corpus.find_root()
    classes = json.loads((root / "interfaces/calibration-schema.json").read_bytes())
    rows = classes["classes"]
    samples = {
        "interfaces/calibration-owner.schema.json": [
            classes, classes | {"classes": rows[1:]},
            classes | {"classes": [*rows, rows[0].copy(), {"extra": True}]},
        ],
        "tools/development-tools.schema.json": [{"rows": []}],
        "tools/proof-reading.schema.json": [
            {"modules": {"not valid": {}, "0": {"constants": {"bad": {}, "also bad": False}}},
             "provenance": {"sources": {"x": "bad", "y": None}}},
        ],
        "interfaces/device-registers.schema.json": [{"platform": {"0": None, "bad key": None}}],
    }
    for name, samples_for_owner in samples.items():
        text = (root / name).read_text(encoding="utf-8")
        oracle = _python_validator(json.loads(text))
        for value in samples_for_owner:
            expected = [(tuple(e.absolute_path), e.json_path, e.message) for e in oracle.iter_errors(value)]
            ensure(bool(expected) == (value is not classes), f"invalid control for {name}")
            with patch.dict(sys.modules, {"jsonschema": None, "referencing": None}):
                bound = _compiled_authored_schema(text)
                actual = [(tuple(e.absolute_path), e.json_path, e.message) for e in bound.findings(value)]
                ensure(actual == expected and bound.is_valid(value) == (not expected),
                       f"nested diagnostics for {name} differed: {actual!r} vs {expected!r}")


def _evaluated_members() -> None:
    from jsonschema import Draft201909Validator

    for rule, value in [({"contains": {"type": "integer"}, "unevaluatedItems": False}, [1]),
                        ({"additionalProperties": {"type": "integer"}, "unevaluatedProperties": False}, {"x": 1})]:
        schema = {"$schema": "https://json-schema.org/draft/2019-09/schema",
                  "properties": {"nested": rule}}
        instance = {"nested": value}
        expected = [(e.json_path, e.message) for e in Draft201909Validator(schema).iter_errors(instance)]
        actual = [(e.json_path, e.message) for e in config_errors(schema, instance)]
        ensure(actual == expected, f"Draft 2019-09 evaluated members changed: {actual} vs {expected}")
        ensure(_compiled_validator(schema) is not None and strict_integer_validator(schema).is_valid(instance),
               "strict readers must retain Draft 2020-12 semantics")

    for extra in (False, {"type": "string"}):
        schema = {"additionalProperties": extra, "unevaluatedProperties": False}
        expected = [e.message for e in _python_validator(schema).iter_errors({"x": 1})]
        actual = [e.message for e in strict_integer_validator(schema).findings({"x": 1})]
        ensure(len(expected) == 2 and actual == expected, "lost an unevaluated property diagnostic")

    # A failed branch can still mark individual elements as evaluated in Python.
    limited = {"contains": {"type": "integer"}, "maxContains": 0}
    for branch in ({"if": True, "then": limited}, {"if": False, "else": limited},
                   {"$defs": {"limited": limited}, "$ref": "#/$defs/limited"}):
        schema = branch | {"unevaluatedItems": False}
        value = [1, 1.0, False]
        expected = [e.message for e in _python_validator(schema).iter_errors(value)]
        actual = [e.message for e in strict_integer_validator(schema).findings(value)]
        ensure(len(expected) == 2 and actual == expected, f"lost matches from {branch}")

    for draft in ("06", "07"):
        schema = {"$schema": f"http://json-schema.org/draft-{draft}/schema#", "contains": False}
        errors = list(config_errors(schema, [1]))
        ensure(len(errors) == 1 and isinstance(errors[0], Finding)
               and errors[0].message == "None of [1] are valid under the given schema",
               f"incorrect Draft {draft} contains diagnostic")


def _draft_selection() -> None:
    # Bind the same bytes under both policies in both orders. A cache keyed
    # only by schema text can silently lose a sibling of a Draft 7 reference.
    for first in (True, False):
        policy = {"$schema": "http://json-schema.org/draft-07/schema#",
                  "title": str(first), "definitions": {"text": {"type": "string"}},
                  "$ref": "#/definitions/text", "maxLength": 1}
        for select in (first, not first, first):
            compiled = _compiled_validator(policy, select_draft=select)
            ensure(compiled is not None and compiled.is_valid("ab") == select,
                   "wrong root draft in the compiled cache")
        ensure(not list(config_errors(policy, "ab"))
               and not strict_integer_validator(policy).is_valid("ab"),
               "the two readers must bind distinct root policies")
    for draft in ("04", "06", "07"):
        declared = {"$schema": f"http://json-schema.org/draft-{draft}/schema#",
                    "type": "integer"}
        compiled = _compiled_validator(declared, select_draft=True)
        ensure(compiled is not None and compiled.is_valid(1.0) == (draft != "04")
               and bool(list(config_errors(declared, 1.0))) == (draft == "04"),
               f"Draft {draft} integer semantics changed")


def _python_values_and_patterns() -> None:
    class Integer(int):
        pass

    class Array(list[object]):
        pass

    shared: list[object] = []
    cyclic: list[object] = []
    cyclic.append(cyclic)
    for value in ([shared, shared], cyclic, Array(), Integer(1)):
        ensure(_domain(value) is None, "non-plain or repeated data reached native conversion")
    fixtures: list[tuple[dict[str, object], object, bool]] = [
        ({"type": "number"}, 3.5, True),
        ({"type": "integer"}, 3.5, False),
        ({"not": {"type": "integer"}}, 1.0, True),
        ({"oneOf": [{"type": "integer"}, {"type": "number"}]}, 1.0, True),
        ({"uniqueItems": True}, [0, 0.0], False),
        ({"const": 0}, 5e-324, False),
        ({"multipleOf": 1}, 5e-324, False),
        ({"minimum": 2**53 + 1}, float(2**53), False),
        ({"minimum": 2**53 + 1}, 2**53, False),
        ({"minimum": 2**53 + 1}, 2**53 + 1, True),
        ({"type": "integer", "minimum": 2**128}, 2**128, True),
        ({"type": "integer", "minimum": 2**128 + 1}, 2**128, False),
        ({"type": "integer"}, Integer(1), False),
        ({"multipleOf": 0.1}, 0.3, False),
        ({"multipleOf": 0.1}, 0.5, True),
        ({"multipleOf": 0.1}, 0.35, False),
        ({"type": "number"}, float("nan"), True),
        ({"type": "number"}, float("inf"), True),
        ({"type": "number"}, float("-inf"), True),
        ({"type": "array"}, (), False),
        ({"type": "array"}, [], True),
        ({"type": "array", "items": {"type": "array"}}, [()], False),
        ({"type": "array", "items": {"type": "array"}}, [[]], True),
        ({"type": "array", "items": {"type": "array"}}, [shared, shared], True),
        ({"type": "array", "items": {"type": "array"}}, cyclic, True),
        ({"type": "array"}, Array(), True),
        ({"type": "object"}, {1: 2}, True),
        ({"type": "object", "additionalProperties": False}, {1: 2}, False),
        ({"format": "ipv4"}, "invalid", True),
        ({"type": "string"}, "\ud800", True),
        ({"const": "\ud800"}, "\ud800", True),
        ({"const": "\ud800"}, "ordinary", False),
        ({"pattern": "a$"}, "a\n", True),
        ({"not": {"pattern": r"^\w+$"}}, "\u00e9", False),
        ({"propertyNames": {"pattern": r"^\w+$"}}, {"\u00e9": 42}, True),
        ({"patternProperties": {r"^\w+$": False}}, {"\u00e9": 42}, False),
        ({"patternProperties": {r"^\w+$": True}, "additionalProperties": False},
         {"\u00e9": 42}, True),
    ]
    for schema, value, expected in fixtures:
        validator = strict_integer_validator(schema)
        errors = list(_python_validator(schema).iter_errors(value))
        ensure(validator.is_valid(value) == expected and bool(errors) != expected,
               f"incorrect verdict for {schema!r} on {value!r}")
        authored = _compiled_authored_schema(json.dumps(schema))
        findings = list(authored.iter_errors(value))
        ensure(all(isinstance(error, ValidationError) for error in findings)
               and [(e.json_path, e.message) for e in findings] ==
               [(e.json_path, e.message) for e in errors] ==
               [(e.json_path, e.message) for e in authored.findings(value)],
               f"authored validation differs from Python for {schema!r} on {value!r}")


def _reference_policy() -> None:
    # Even when neither branch exists, Python evaluates the condition.
    condition_only = {"if": {"$ref": "https://example.invalid/outside"}}
    ensure(_compiled_validator(condition_only) is None, "ignored an unresolved if reference")
    try:
        strict_integer_validator(condition_only).is_valid("resolve")
    except Unresolvable:
        pass
    else:
        raise AssertionError("unresolved condition did not reach the offline reader")

    for branch, active in (("then", True), ("else", False)):
        external = {"$ref": "https://example.invalid/outside"}
        ensure(strict_integer_validator({branch: external}).is_valid("resolve"),
               f"{branch} without if attempted retrieval")
        authored = _compiled_authored_schema(json.dumps({branch: external, "type": "string"}))
        compiled = authored._compiled
        ensure(compiled is not None and compiled.is_valid("resolve") and not compiled.is_valid(0),
               f"compiled schema failed to ignore {branch} without if or lost the sibling type")
        condition = {"const": "resolve"} if active else {"not": {"const": "resolve"}}
        conditional = {"if": condition, branch: external}
        for bound in (strict_integer_validator(conditional),
                      _compiled_authored_schema(json.dumps(conditional))):
            ensure(not list(bound.iter_errors("dormant")), f"dormant {branch} attempted retrieval")
            try:
                list(bound.iter_errors("resolve"))
            except Unresolvable:
                pass
            else:
                raise AssertionError(f"active {branch} allowed external retrieval")


def _reference_comparisons() -> None:
    def compare(schema: dict[str, object], accepted: list[object], rejected: list[object],
                *, native: bool) -> None:
        caller = strict_integer_validator(schema)
        authored = _compiled_authored_schema(json.dumps(schema))
        oracle = _python_validator(schema)
        compiled = authored._compiled
        ensure((compiled is not None) == native, f"wrong reference engine for {schema!r}")
        for values, expected in ((accepted, True), (rejected, False)):
            for value in values:
                diagnostics = [(e.json_path, e.message) for e in oracle.iter_errors(value)]
                ensure(caller.is_valid(value) == expected and bool(diagnostics) != expected
                       and [(e.json_path, e.message) for e in authored.findings(value)] == diagnostics,
                       f"reference verdict changed for {schema!r} on {value!r}")
                if compiled is not None and _domain(value) is not None:
                    engine = authored._engine(value)
                    ensure(engine is not None and engine.is_valid(value) == expected,
                           f"compiled reference disagreed for {schema!r} on {value!r}")

    # A branch without an if can still be the target of an explicit reference.
    for branch in ("then", "else"):
        compare({branch: {"type": "string"}, "$ref": f"#/{branch}"},
                ["text"], [0], native=True)
        compare({branch: {"$anchor": "target", "type": "string"}, "$ref": "#target"},
                ["text"], [0], native=True)
        compare({"$id": "https://example.invalid/root", "$ref": "target",
                 branch: {"$id": "target", "type": "string"}},
                ["text"], [0], native=True)

    # Each numeric pointer resolves against its own resource, including in a union.
    compare({"$id": "https://example.invalid/root", "$defs": {
        "0": {"type": "integer"},
        "child": {"$id": "child", "$defs": {"0": {"type": "string"}}, "$ref": "#/$defs/0"}},
        "oneOf": [{"$ref": "#/$defs/0"}, {"$ref": "child"}]},
        [1, "text"], [False, {}], native=True)
    compare({"$defs": {"fields": {"properties": {"count": {"type": "integer"}}}},
             "$ref": "#/$defs/fields", "unevaluatedProperties": False},
            [{"count": 1}], [{"count": 1, "extra": 0}], native=True)
    compare({"$defs": {"count": {"type": "integer"}},
             "contains": {"$ref": "#/$defs/count"}, "unevaluatedItems": False},
            [[1, 2]], [[1, False], [1, 2.0]], native=True)

    draft7 = "http://json-schema.org/draft-07/schema#"
    compare({"$schema": draft7, "$defs": {"text": {"type": "string"}},
             "$ref": "#/$defs/text", "maxLength": 1}, ["a"], ["ab", 0], native=True)
    compare({"$defs": {"items": {"$schema": draft7, "type": "array",
                                 "contains": {"type": "integer"}, "minContains": 2}},
             "$ref": "#/$defs/items"}, [[1]], [["x"]], native=False)
    compare({"$dynamicAnchor": "node", "type": "object", "properties": {
        "count": {"type": "integer"}, "child": {"$dynamicRef": "#node"}}},
        [{"child": {"count": 1}}], [{"child": {"count": 1.0}}, {"child": 1}], native=True)
    compare({"$id": "https://example.invalid/base/", "$defs": {
        "target": {"$id": "nested/", "$dynamicAnchor": "value", "type": "integer"}},
        "$dynamicRef": "nested/#value"}, [1], [False, "abc", 1.0], native=True)
    # The caller binds a 2020-12 root and ignores the older recursive keyword.
    compare({"$schema": "https://json-schema.org/draft/2019-09/schema", "type": "object",
             "properties": {"child": {"$recursiveRef": "#"}}},
            [{"child": {}}, {"child": 1}], [1], native=False)


def _generated_comparisons() -> None:
    from hypothesis import example, given
    from hypothesis import strategies as st

    scalar = st.one_of(st.none(), st.booleans(), st.integers(-3, 3),
                       st.sampled_from((1.0, -0.5, 2**128, "", "a\n", "\u00e9", "42")))

    @given(st.lists(scalar, max_size=5), scalar, st.sampled_from((r"^\w+$", "a$", "^[0-9]+$")),
           st.sampled_from(("anyOf", "oneOf", "allOf")))
    @example([1, "\u00e9"], 2, r"^\w+$", "anyOf")
    @example([False, 1.0, "a\n"], None, "a$", "oneOf")
    def compare(items: list[object], count: object, pattern: str, branch: str) -> None:
        integer = {"type": "integer", "minimum": 0}
        text = {"type": "string", "pattern": pattern}
        definitions: dict[str, object] = {"item": {branch: [integer, text]}}
        schema = {"$defs": definitions, "properties": {
            "items": {"type": "array", "items": {"$ref": "#/$defs/item"}},
            "count": integer}}
        value = {"count": count, "items": items}
        caller = strict_integer_validator(schema)
        # Keep the caller binding alive across changes to a referenced definition.
        for rule in (definitions["item"], text, integer):
            definitions["item"] = rule
            expected = [(e.json_path, e.message) for e in _python_validator(schema).iter_errors(value)]
            for validator in (caller, _compiled_authored_schema(json.dumps(schema))):
                observed = [(e.json_path, e.message) for e in validator.findings(value)]
                ensure(observed == expected and validator.is_valid(value) == (not expected),
                       f"schema {rule!r} returned {observed!r}, expected {expected!r}")

    run_generated(compare, max_examples=64)


def _numeric_boundaries() -> None:
    from math import nextafter

    from jsonschema import Draft202012Validator
    from referencing import Registry

    values = (0.0, -0.0, 1.0, -1.0, 3.5, 5e-324, -5e-324, nextafter(1.0, 0.0),
              nextafter(1.0, 2.0), 2**52 - 0.5, float(2**53 - 1), float(2**53))
    for keyword in ("const", "minimum", "exclusiveMaximum", "multipleOf"):
        for number in (1, 3, 2**53 + 1, 2**128):
            # Negation turns an incorrect native rejection into a false acceptance.
            for policy in ({keyword: number}, {"not": {keyword: number}}):
                strict = strict_integer_validator(policy, owned=True)
                oracle = Draft202012Validator(policy, registry=Registry())
                for value in values:
                    expected = oracle.is_valid(value)
                    ensure(strict.is_valid(value) == expected
                           and (not list(config_errors(policy, value))) == expected,
                           f"numeric decision changed for {policy!r} on {value!r}")


def _numeric_keywords() -> None:
    from jsonschema import Draft202012Validator
    from referencing import Registry

    # Use actual keyword dispatch inside references and branches. Rejecting all
    # whole floats up front would change const, enum, not and oneOf decisions.
    for divisor in (0.1, 1.0, 5e-324, 1e308):
        number = {"multipleOf": divisor}
        integer = {"type": ["integer", "null"]}
        for rule in (number, {"not": number}, {"if": number, "then": integer},
                     {"oneOf": [integer, number]}, {"enum": [0, 1]}, {"multipleOf": 3}):
            schema = {"$defs": {"value": rule, "decimal": number},
                      "properties": {"n": {"$ref": "#/$defs/value"}}}
            oracle = _python_validator(schema)
            draft = Draft202012Validator(schema, registry=Registry())
            strict = strict_integer_validator(schema, owned=True)
            selected = _compiled_validator(schema, select_draft=True)
            for value in (True, None, "a", 0, -0.0, 0.3, 0.5, 1, 1.0, 5e-324, 2**128):
                data = {"n": value, "other": 1.0}
                engine = strict._engine(data)
                ensure(engine is not None and selected is not None
                       and engine.is_valid(data) == oracle.is_valid(data)
                       and selected.is_valid(data) == draft.is_valid(data),
                       f"numeric keyword policy changed for {rule!r} on {value!r}")


def _edited_subschema() -> None:
    properties: dict[str, object] = {"count": {}}
    validator = strict_integer_validator({"properties": properties})
    value = {"count": "text"}
    ensure(validator.is_valid(value), "initial property should accept text")
    properties["count"] = {"type": "integer"}
    errors = list(validator.findings(value))
    ensure(not validator.is_valid(value) and [e.json_path for e in errors] == ["$.count"],
           "a stale bound schema hid an edited property constraint")
    properties["count"] = {"patternProperties": {"^x": False}}
    ensure(validator.is_valid(value) and not validator.is_valid({"count": {"x": 0}}),
           "an edit requiring Python retained the old compiled schema")
    properties["count"] = {"type": "string"}
    ensure(validator.is_valid(value) and not validator.is_valid({"count": 0}),
           "returning to a compiled schema reused stale fallback constraints")


def _authored_schema() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-schema-") as directory:
        path = Path(directory) / "policy.schema.json"
        path.write_text(json.dumps({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object", "required": ["count"], "additionalProperties": False,
            "properties": {"count": {"type": "integer"}}}), encoding="utf-8")
        validate(path, {"count": 1})
        for value in ({"count": True}, {"count": 1.0}, {"count": 1.5}, {},
                      {"count": 1, "extra": 2}):
            try:
                validate(path, value)
            except ValueError as error:
                ensure(str(path) in str(error) and "$" in str(error),
                       f"a finding lost its schema or data path: {error}")
            else:
                raise AssertionError(f"authored schema admitted {value!r}")
        for contents in (None, "{", '{"type":"object","type":"array"}',
                         r'{"properties":{"count":{"type":"string","\u0074ype":"integer"}}}',
                         '{"type":"unknown"}', "null", "[]", "\ufffd",
                         '{"$defs":{"unused":{"pattern":"["}}}',
                         '{"$ref":"#/$defs/missing"}',
                         '{"$ref":"https://example.invalid/unavailable.schema.json"}',
                         '{"$dynamicRef":"https://example.invalid/unavailable.schema.json"}'):
            if contents is None:
                path.unlink()
            else:
                path.write_text(contents, encoding="utf-8")
            try:
                validate(path, {})
            except ValueError as error:
                ensure(str(path) in str(error) and "cannot read a valid schema" in str(error),
                       f"malformed owner diagnostic lost context: {error}")
            else:
                raise AssertionError(f"schema owner did not refuse {contents!r}")
        path.write_text('false', encoding="utf-8")
        try:
            validate(path, {})
        except ValueError as error:
            ensure("$: False schema" in str(error)
                   and "cannot read a valid schema" not in str(error),
                   f"a false schema must produce an ordinary data finding: {error}")
        else:
            raise AssertionError("a false schema admitted data")
        path.write_text('{"$defs":{"count":{"type":"integer"}},'
                        '"$ref":"#/$defs/count"}', encoding="utf-8")
        validate(path, 1)

        path.write_text(json.dumps({"properties": {
            "second": {"type": "integer"}, "first": {"type": "integer"}}}), encoding="utf-8")
        try:
            validate(path, {"second": False, "first": "x"})
        except ValueError as error:
            ensure(str(error) == f"{path}: $.first: 'x' is not of type 'integer'; "
                   "$.second: False is not of type 'integer'",
                   f"authored findings lost JSONPath order or message text: {error}")
        else:
            raise AssertionError("authored validation lost both findings")

        external = path.with_name("external.schema.json")
        external.write_text("true", encoding="utf-8")
        validator = strict_integer_validator({"$ref": external.as_uri()})
        try:
            validator.is_valid({})
        except Unresolvable:
            pass
        else:
            raise AssertionError("schema resolution read a local file")


def _authored_acceleration() -> None:
    schema = {
        "$defs": {"fields": {"properties": {"count": {"type": "integer", "minimum": 2**128},
                                             "name": {"pattern": r"^\w+$"}}}},
        "$ref": "#/$defs/fields", "unevaluatedProperties": False,
    }
    validator = _compiled_authored_schema(json.dumps(schema))
    compiled = validator._compiled
    if compiled is None:
        raise AssertionError("an eligible authored schema did not compile")
    good = {"count": 2**128, "name": "\u00e9"}
    ensure(compiled.is_valid(good) and not list(validator.iter_errors(good)),
           "native acceptance lost an eligible authored schema")
    for value in (good | {"count": 2**128 - 1}, good | {"name": "-"}, good | {"extra": 0}):
        ensure(not compiled.is_valid(value) and bool(list(validator.iter_errors(value))),
               f"native acceptance skipped an authored constraint for {value!r}")


def cases() -> list[Case]:
    return [Case("generated-strict-integer-values", _integer_values),
            Case("compiled-number-boundaries", _numeric_boundaries),
            Case("compiled-numeric-keywords", _numeric_keywords),
            Case("generated-schema-verdicts-and-ordered-diagnostics", _generated_comparisons),
            Case("caller-schema-policy-and-diagnostics", _caller_schema_policy),
            Case("python-values-and-patterns", _python_values_and_patterns),
            Case("offline-and-local-schema-references", _reference_policy),
            Case("draft-and-reference-engine-comparisons", _reference_comparisons),
            Case("edited-subschema-has-no-stale-acceptance", _edited_subschema),
            Case("authored-schema-refusals", _authored_schema),
            Case("authored-native-validation-retains-constraints", _authored_acceleration),
            Case("lazy-jsonschema-import", _lazy_import),
            Case("compiled-root-draft-selection", _draft_selection),
            Case("tracked-strict-schema-diagnostics", _tracked_schemas),
            Case("nested-schema-readers-without-legacy-imports", _nested_readers),
            Case("evaluated-members-and-draft-diagnostics", _evaluated_members),
            Case("native-decisions-before-diagnostics", _native_decisions)]
