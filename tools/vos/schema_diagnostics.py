# SPDX-License-Identifier: Apache-2.0
"""Render native JSON Schema findings in the order and spelling readers expect."""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from jsonschema_rs import ValidationError, ValidationErrorKind, Validator


_DOT_NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*$")
_EVALUATED_AT = {"then": "if", "else": "if", "minContains": "contains", "maxContains": "contains"}
_BOUNDS = {
    "minimum": "is less than the minimum of",
    "maximum": "is greater than the maximum of",
    "exclusiveMinimum": "is less than or equal to the minimum of",
    "exclusiveMaximum": "is greater than or equal to the maximum of",
    "multipleOf": "is not a multiple of",
}
_LENGTHS = {
    "minLength": "is too short", "minItems": "is too short",
    "maxLength": "is too long", "maxItems": "is too long",
    "minProperties": "does not have enough properties", "maxProperties": "has too many properties",
}


@dataclass(frozen=True, slots=True)
class Finding:
    absolute_path: tuple[str | int, ...]
    message: str

    @property
    def json_path(self) -> str:
        parts = ["$"]
        for step in self.absolute_path:
            if isinstance(step, int):
                parts.append(f"[{step}]")
            elif _DOT_NAME.match(step):
                parts.append(f".{step}")
            else:
                name = step.replace("\\", "\\\\").replace("'", "\\'")
                parts.append(f"['{name}']")
        return "".join(parts)


def _message(kind: ValidationErrorKind, constraint: object, value: object) -> str | None:
    # Custom keywords expose the same name as the built-in assertion. Use the
    # original arguments so object order and numeric spellings survive conversion.
    key = kind.name
    if key == "type":
        choices = constraint if isinstance(constraint, list) else [constraint]
        return f"{value!r} is not of type {', '.join(map(repr, choices))}"
    if key == "pattern":
        return f"{value!r} does not match {constraint!r}"
    if key == "enum":
        return f"{value!r} is not one of {constraint!r}"
    if key == "const":
        return f"{constraint!r} was expected"
    if key == "not":
        return f"{value!r} should not be valid under {constraint!r}"
    if key == "uniqueItems":
        return f"{value!r} has non-unique elements"
    if key in _BOUNDS and type(constraint) in (int, float):
        return f"{value!r} {_BOUNDS[key]} {constraint!r}"
    if key in _LENGTHS:
        detail = _LENGTHS[key]
        if key.startswith("min") and constraint == 1:
            detail = "should be non-empty"
        elif key.startswith("max") and constraint == 0:
            detail = "is expected to be empty"
        return f"{value!r} {detail}"
    if key in ("additionalProperties", "unevaluatedProperties") and constraint is False:
        names = sorted(kind.as_dict()["unexpected"])
        label = "Additional" if key == "additionalProperties" else "Unevaluated"
        verb = "was" if len(names) == 1 else "were"
        return f"{label} properties are not allowed ({', '.join(map(repr, names))} {verb} unexpected)"
    if key == "oneOf" and isinstance(constraint, list):
        branches = zip(constraint, kind.as_dict()["context"], strict=True)
        successes = [repr(branch) for branch, failures in branches if not failures]
        if len(successes) == 1:
            return None
        if successes:
            # The first successful branch is reported after all later matches.
            successes.append(successes.pop(0))
            return f"{value!r} is valid under each of {', '.join(successes)}"
    if key in ("anyOf", "oneOf"):
        return f"{value!r} is not valid under any of the given schemas"
    return None


def _pointer(parts: Iterable[str | int]) -> str:
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


@dataclass
class _ArrayDetails:
    """Recover positions only for failures whose error kinds omit them."""

    compiled: Validator | None
    instance: object

    @cached_property
    def positions(self) -> dict[tuple[str, str], list[int]]:
        positions: dict[tuple[str, str], list[int]] = {}
        if self.compiled is None:
            return positions
        # Index by both paths. One rule can apply to many arrays, and several
        # branches can apply different rules to the very same array.
        for unit in self.compiled.evaluate(self.instance).list()["details"]:
            errors = unit.get("errors", {})
            if not errors:
                continue
            route, path = unit["evaluationPath"], unit["instanceLocation"]
            if "minContains" in errors:
                matches = unit.get("droppedAnnotations", [])
                if isinstance(matches, list):
                    indices = [i for i in matches if type(i) is int]
                    if len(indices) == len(matches):
                        positions[route, path] = indices
            elif "falseSchema" in errors and route.endswith("/unevaluatedItems"):
                parent, _, index = path.rpartition("/")
                positions.setdefault((route, parent), []).append(int(index))
        return positions

    def message(self, error: ValidationError, rule: object, value: list[Any]) -> str | None:
        from jsonschema_rs import Draft6Validator, Draft7Validator

        key = error.kind.name
        if key == "maxContains":
            return f"Too many items match the given schema (expected at most {rule})"
        if key == "unevaluatedItems":
            if rule is not False:
                return None
            indices = self.positions[_pointer(error.evaluation_path), _pointer(error.instance_path)]
            if len(indices) != len(error.kind.as_dict()["unexpected"]):
                return None
            items = ", ".join(repr(value[i]) for i in indices)
            verb = "was" if len(indices) == 1 else "were"
            return f"Unevaluated items are not allowed ({items} {verb} unexpected)"
        if key == "minContains" and rule != 1:
            route = _pointer(error.evaluation_path[:-1]) + "/contains"
            count = len(self.positions[route, _pointer(error.instance_path)])
            if count:
                return f"Too few items match the given schema (expected at least {rule} but only {count} matched)"
        if isinstance(self.compiled, (Draft6Validator, Draft7Validator)):
            return f"None of {value!r} are valid under the given schema"
        return f"{value!r} does not contain items matching the given schema"


def _ordered(root: Mapping[str, Any] | bool, instance: object,
             error: ValidationError, resources: Mapping[str, Mapping[str, Any]] | None,
             ranks: dict[tuple[int, ...], dict[str, int]],
             arrays: _ArrayDetails) -> tuple[list[int], Finding] | None:
    """Recover traversal order from schema positions and data indices along the evaluation."""
    path = tuple(error.instance_path)
    kind = error.kind

    node: Any = root
    value: Any = instance
    order: list[int] = []
    depth = 0
    route = iter(error.evaluation_path)
    for keyword in route:
        if not isinstance(node, dict) or not isinstance(keyword, str):
            return None
        if node is not root and ("$id" in node or "id" in node):
            return None
        order.append(tuple(node).index(_EVALUATED_AT.get(keyword, keyword)))
        rule = node[keyword]
        if keyword == "additionalProperties" and "unevaluatedProperties" in node:
            # Python can also report a failed extra as unevaluated. A native
            # error for the extra alone cannot tell us if that finding is due.
            return None
        if keyword in ("$ref", "then", "else") and "unevaluatedItems" in node:
            # Python retains matches from a failed reference or chosen branch.
            # Rust can discard them when collecting unevaluated item indices.
            return None
        if keyword == "$ref":
            if not isinstance(rule, str) or not rule or "%" in rule:
                return None
            name, separator, pointer = rule.partition("#")
            if name:
                # Only exact, caller-provided filenames may change the document.
                if resources is None or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
                    return None
                if name not in resources:
                    return None
                root = resources[name]
            node = root
            if not separator:
                continue
            if not pointer.startswith("/"):
                return None
            for token in pointer[1:].split("/"):
                if not isinstance(node, dict):
                    return None
                node = node[token.replace("~1", "/").replace("~0", "~")]
        elif keyword == "allOf":
            index = next(route)
            if not isinstance(index, int):
                return None
            order.append(index)
            node = rule[index]
        elif keyword in ("then", "else"):
            node = rule
        elif keyword == "propertyNames":
            # The wrapped error describes a name, but the path stays at its object.
            inner = kind.as_dict()["error"]
            name = inner.instance
            if not isinstance(value, dict) or not isinstance(name, str):
                return None
            scope = tuple(order)
            if scope not in ranks:
                ranks[scope] = {key: i for i, key in enumerate(value)}
            order.append(ranks[scope][name])
            kind = inner.kind
            value = name
            node = rule
        elif keyword == "additionalProperties" and isinstance(rule, dict):
            name = path[depth]
            if not isinstance(value, dict) or not isinstance(name, str) or "patternProperties" in node:
                return None
            # Python visits a set built from every extra in input order. Even
            # successful members can change the positions of the failing ones.
            scope = tuple(order)
            if scope not in ranks:
                declared = node.get("properties", {})
                extras = (key for key in value if key not in declared)
                ranks[scope] = {key: i for i, key in enumerate(set(extras))}
            order.append(ranks[scope][name])
            value = value[name]
            depth += 1
            node = rule
        elif keyword in ("properties", "prefixItems", "items"):
            step = path[depth]
            if keyword == "properties":
                if next(route) != step or not isinstance(step, str):
                    return None
                order.append(tuple(rule).index(step))
                node = rule[step]
            else:
                if not isinstance(step, int):
                    return None
                order.append(step)
                if isinstance(rule, list):
                    if next(route) != step:
                        return None
                    node = rule[step]
                else:
                    node = rule
            value = value[step]
            if node is False:
                # Direct false properties and positional schemas report at
                # their parent. A blanket false items rule can group failures.
                if rule is False:
                    return None
                path = path[:-1]
            else:
                depth += 1
        else:
            if keyword != kind.name or depth != len(path) or next(route, None) is not None:
                return None
            if keyword == "required":
                missing = kind.as_dict()["property"]
                order.append(rule.index(missing))
                return order, Finding(path, f"{missing!r} is a required property")
            if keyword == "additionalProperties" and "patternProperties" in node:
                return None
            if keyword in ("contains", "minContains", "maxContains", "unevaluatedItems"):
                message = arrays.message(error, rule, value)
            else:
                message = _message(kind, rule, value)
            return (order, Finding(path, message)) if message is not None else None
    if node is False and kind.name == "falseSchema" and depth == len(path):
        return order, Finding(path, f"False schema does not allow {value!r}")
    return None


def translate(schema: Mapping[str, Any] | bool, instance: object,
              errors: Iterable[ValidationError], *,
              compiled: Validator | None = None,
              resources: Mapping[str, Mapping[str, Any]] | None = None) -> list[Finding] | None:
    """Translate a complete rejection or defer the whole set if any path is ambiguous."""
    findings: list[tuple[list[int], Finding]] = []
    ranks: dict[tuple[int, ...], dict[str, int]] = {}
    arrays = _ArrayDetails(compiled, instance)
    for error in errors:
        try:
            result = _ordered(schema, instance, error, resources, ranks, arrays)
        except (LookupError, StopIteration, TypeError, ValueError):
            return None
        if result is None:
            return None
        findings.append(result)
    findings.sort(key=lambda pair: pair[0])
    return [finding for _, finding in findings]
