# SPDX-License-Identifier: Apache-2.0
"""Compare ordered Rust diagnostics against an independent Python validator."""

import os
import subprocess
import sys
from collections.abc import Iterable
from itertools import permutations
from pathlib import Path
from typing import Any

import jsonschema
import jsonschema_rs
from referencing import Registry

from tests.harness import Case, ensure
from vos.schema_diagnostics import translate


def _compare(schema: dict[str, Any] | bool, value: object, *,
             custom: bool = False) -> None:
    class Refusal:
        """Force a custom keyword failure for a value the oracle also rejects."""

        def __init__(self, parent_schema: dict[str, Any], value: object,
                     schema_path: list[str | int]) -> None:
            pass

        def validate(self, instance: object) -> None:
            raise ValueError("native callback text must not leak into diagnostics")

    checker = jsonschema.Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _checker, item: type(item) is int)
    oracle = jsonschema.validators.extend(jsonschema.Draft202012Validator, type_checker=checker)
    expected = [(tuple(e.absolute_path), e.json_path, e.message)
                for e in oracle(schema, registry=Registry()).iter_errors(value)]
    keywords: dict[str, type[jsonschema_rs.KeywordValidator]] | None
    keywords = {"type": Refusal, "pattern": Refusal, "multipleOf": Refusal} if custom else None
    native = jsonschema_rs.Draft202012Validator(schema, offline=True, validate_formats=False,
                                                keywords=keywords)
    errors = list(native.iter_errors(value))
    ensure(bool(errors) and bool(expected), f"expected rejection by both engines: {schema!r}")
    streams: tuple[Iterable[jsonschema_rs.ValidationError], ...] = (errors, reversed(errors))
    for stream in streams:
        findings = translate(schema, value, stream, compiled=native)
        if findings is None:
            raise AssertionError(f"unexpected fallback: {schema!r} on {value!r}")
        actual = [(f.absolute_path, f.json_path, f.message) for f in findings]
        ensure(actual == expected, f"{schema!r} on {value!r} gave {actual!r}, expected {expected!r}")


def _traversal_order() -> None:
    schema: dict[str, Any] = {
        "$defs": {"name/part~": {"pattern": "^[a-z]+$", "type": "string"}},
        "properties": {
            "names": {"items": {"$ref": "#/$defs/name~1part~0"}},
            "count": {"minimum": 7, "type": "string", "enum": [1, 2]},
            "_a'b\\c": {"const": True},
        },
        "required": ["missing2", "count", "missing1"],
        "additionalProperties": False,
    }
    value = {"extraZ": 1, "count": 4, "_a'b\\c": False, "names": ["A", 2], "extraA": 2}
    for keys in permutations(schema):
        _compare({key: schema[key] for key in keys}, value)
    _compare({"items": {"type": "integer"}, "prefixItems": [{"enum": [1]}, {"type": "string"}]},
             ["x", 4, None, "y"])
    _compare({"then": {"required": ["missing"]}, "minProperties": 2, "if": True}, {})
    _compare({"if": False, "required": ["a"], "else": {"required": ["b"]}}, {})
    _compare({"properties": {"0": {"type": ["string", "array"]}}, "unevaluatedProperties": False},
             {"0": True, "extra": 1})


def _object_keys() -> None:
    schema = {
        "$defs": {"register": {"required": ["width", "offset"],
                               "properties": {"name": {"type": "string"}}}},
        "items": {"properties": {"version": {"const": 1}},
                  "additionalProperties": {"$ref": "#/$defs/register"}},
    }
    valid = {f"r{i}": {"width": 8, "offset": i} for i in range(10)}
    _compare(schema, [{**valid, "r4": {"name": 4}, "version": 1},
                      {**valid, "r8": {"name": 8}, "version": 2}])
    failures = {**valid, "r2": {"name": 2}, "r7": {}, "r6": {"width": 1}, "version": 2}
    _compare(schema, [failures, dict(reversed(failures.items()))])
    _compare({"additionalProperties": {"type": "integer"}}, {"z": "a", "x": "b"})

    # Check names in insertion order and their values in set order, with
    # several independent groups of failing keys under the same rule.
    modules = {
        "$defs": {"module": {"pattern": "^[A-Z]", "minLength": 2}},
        "properties": {"modules": {
            "propertyNames": {"$ref": "#/$defs/module"},
            "additionalProperties": {"propertyNames": {"pattern": "^[a-z]+$"},
                                     "additionalProperties": {"type": "string"}}}},
    }
    data = {"z": {"Z": 1, "A": [], "name": "ok"}, "Alpha": {}, "bad": {"B": 3, "C": 4}}
    _compare(modules, {"modules": data})
    _compare(modules, {"modules": dict(reversed(data.items()))})


def _hash_seeds() -> None:
    for seed in ("0", "1", "12345"):
        child = subprocess.run(
            [sys.executable, "-c", "from tests.test_schema_diagnostics import _object_keys; _object_keys()"],
            cwd=Path(__file__).resolve().parents[1], check=False, capture_output=True, text=True,
            env={**os.environ, "PYTHONHASHSEED": seed})
        ensure(child.returncode == 0, f"object diagnostics differ under hash seed {seed}: {child.stderr}")


def _property_names_and_false_schemas() -> None:
    _compare({"required": ["missing"], "propertyNames": {"pattern": "^a"}}, {"extra": 1})
    _compare({"propertyNames": {"pattern": "^a"}}, {"z": 1, "b": 2}, custom=True)
    _compare({"propertyNames": False}, {"z": 1, "a": "two"})
    _compare({"items": {"properties": {"x": False}}}, [{"x": 1}, {"x": 2}])
    _compare({"prefixItems": [True, False, False]}, ["good", "bad", "also bad"])
    _compare({"$defs": {"no": False}, "properties": {"forbidden": {"$ref": "#/$defs/no"}}},
             {"forbidden": 2})
    _compare({"allOf": [False, {"if": True, "then": False}]}, 2)


def _array_positions() -> None:
    for key in ("minContains", "maxContains"):
        for limit, data in ((2, []), (2, [None, 1]), (1, [1, 2, None])):
            rule = {key: limit, "maxItems": 0, "contains": {"type": "integer"}}
            _compare(rule, data)

    # Test both axes of the position lookup, including escaped pointer segments.
    rules = {"allOf": [{"contains": {"type": kind}, "minContains": 3}
                       for kind in ("number", "string")], "unevaluatedItems": False}
    schema = {"$defs": {"rows": rules},
              "properties": {"a~/b": {"items": {"$ref": "#/$defs/rows"}}}}
    _compare(schema, {"a~/b": [[1, "ok", 2], [True, "ok", "ok"], []]})
    # The binding sorts object keys in error text. Preserve the original
    # order, including when two items have equal values.
    _compare({"prefixItems": [{}], "unevaluatedItems": False},
             [{"a": 1, "b": 2}, {"b": 2, "a": 1}, False, None, "x"])


def _messages() -> None:
    _compare(False, {"z": 1, "a": 0})
    _compare({"type": "integer"}, 1.0, custom=True)
    _compare({"pattern": "^[a-z]+$"}, "!", custom=True)
    _compare({"multipleOf": 0.1}, 0.3, custom=True)
    _compare({"allOf": [{"minimum": 2, "multipleOf": 2, "exclusiveMinimum": 1},
                        {"maximum": 0, "exclusiveMaximum": 1}],
              "anyOf": [{"type": "boolean"}, {"type": "string"}]}, 1)
    _compare({"oneOf": [{"type": "null"}, {"type": "string"}]}, False)
    _compare({"oneOf": [{"type": "array"}, {"minimum": 2}, {}, {"type": "integer"}]}, 3)
    _compare({"not": {"type": "array"}, "uniqueItems": True, "maxItems": 1}, [2, 2])
    _compare({"minLength": 1}, "")
    _compare({"maxLength": 0}, "a")
    _compare({"minItems": 2, "minProperties": 1}, [])
    _compare({"minProperties": 1}, {})
    _compare({"minProperties": 2}, {"x": "y"})
    _compare({"maxProperties": 0}, {"a": 1})
    _compare({"unevaluatedProperties": False}, {"z": 0, "a": 2})
    _compare({"maxProperties": 1}, {"z": "Z", "a": "A"})


def _resources() -> None:
    draft = "http://json-schema.org/draft-07/schema#"
    base = "https://example.invalid/schema/"
    schema = {"$schema": draft, "$id": base + "bom-1.5.schema.json",
              "properties": {"signature": {"$ref": "#/definitions/signature"},
                             "license": {"$ref": "spdx.schema.json"}},
              "definitions": {"signature": {"$ref": "jsf-0.82.schema.json#/definitions/signature"}}}
    jsf = "jsf-0.82.schema.json"
    spdx = "spdx.schema.json"
    resources: dict[str, dict[str, Any]] = {
        jsf: {"$schema": draft, "$id": base + jsf, "definitions": {
            "signature": {"properties": {"signer": {"$ref": "#/definitions/signer"}}},
            "signer": {"required": ["algorithm", "value"]}}},
        spdx: {"$schema": draft, "$id": base + spdx, "enum": ["Apache-2.0", "MIT"]},
    }
    documents = [(doc["$id"], doc) for doc in resources.values()]
    registry = jsonschema_rs.Registry(documents, draft=jsonschema_rs.Draft7)
    native = jsonschema_rs.Draft7Validator(schema, registry=registry, offline=True)
    oracle = jsonschema.Draft7Validator(schema, registry=Registry().with_contents(documents))
    value = {"license": "unknown-id", "signature": {"signer": {}}}
    errors = list(native.iter_errors(value))
    expected = [(e.json_path, e.message) for e in oracle.iter_errors(value)]
    findings = translate(schema, value, errors, compiled=native, resources=resources)
    ensure(len(expected) == 3 and findings is not None
           and [(f.json_path, f.message) for f in findings] == expected,
           f"relative resource lost diagnostic order or local scope: {findings}")
    ensure(translate(schema, value, errors, compiled=native) is None, "an unbound resource was resolved")
    for missing in resources:
        incomplete = {name: doc for name, doc in resources.items() if name != missing}
        ensure(translate(schema, value, errors, compiled=native, resources=incomplete) is None,
               f"missing resource {missing} lost a finding")


def _fallback() -> None:
    # A partially translated rejection would silently discard other findings.
    for schema, value in [
        ({"required": ["missing"], "properties": {"x": {"items": False}}}, {"x": [1]}),
        ({"items": False}, [0, 1]),
        ({"additionalProperties": False, "unevaluatedProperties": False}, {"x": 1}),
        ({"patternProperties": {"x": {}}, "additionalProperties": False}, {"a": "b"}),
        ({"patternProperties": {"x": {}}, "additionalProperties": {"type": "integer"}}, {"a": "b"}),
        ({"$defs": {"target": {"$anchor": "word", "type": "string"}}, "$ref": "#word"}, 3),
    ]:
        native = jsonschema_rs.Draft202012Validator(schema, offline=True)
        ensure(translate(schema, value, native.iter_errors(value), compiled=native) is None,
               f"ambiguous path translated: {schema!r}")
    draft4 = {"minimum": 2, "exclusiveMinimum": True}
    legacy = jsonschema_rs.Draft4Validator(draft4, offline=True)
    ensure(translate(draft4, 2, legacy.iter_errors(2), compiled=legacy) is None,
           "Draft 4 boolean limit rendered as a number")


def cases() -> list[Case]:
    return [Case("native-findings-in-schema-order", _traversal_order),
            Case("object-key-traversal-order", _object_keys),
            Case("object-key-traversal-under-hash-seeds", _hash_seeds),
            Case("property-names-and-nested-false-paths", _property_names_and_false_schemas),
            Case("array-counts-and-unevaluated-indices", _array_positions),
            Case("native-keyword-messages", _messages),
            Case("offline-named-resources-preserve-diagnostic-scope", _resources),
            Case("ambiguous-native-findings-fall-back-together", _fallback)]
