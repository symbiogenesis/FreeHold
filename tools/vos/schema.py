# SPDX-License-Identifier: Apache-2.0
"""Offline JSON Schema validation with exact Python integer and regex semantics."""

import json
import math
import re
from collections.abc import Generator, Iterator, Mapping
from contextlib import contextmanager
from functools import cache, cached_property, lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from vos.jsonutil import unique_object

if TYPE_CHECKING:
    from jsonschema.exceptions import ValidationError
    from jsonschema.protocols import Validator as PythonValidator
    from jsonschema_rs import KeywordValidator
    from jsonschema_rs import Validator as CompiledValidator

    from vos.schema_diagnostics import Finding


_DRAFT = "https://json-schema.org/draft/2020-12/schema"
_DRAFT_2019 = "https://json-schema.org/draft/2019-09/schema"
_ROOT_DRAFTS = {
    _DRAFT, _DRAFT_2019,
    "http://json-schema.org/draft-07/schema#", "http://json-schema.org/draft-06/schema#",
    "http://json-schema.org/draft-04/schema#",
}
_PLAIN_SCALARS = {bool, int, str, type(None)}
_STRICT_TYPES = {"null": (type(None),), "boolean": (bool,), "integer": (int,),
                 "number": (int, float), "string": (str,), "array": (list,), "object": (dict,)}
_PYTHON_KEYWORDS = {"$recursiveRef", "patternProperties"}


def _is_integer(checker: object, value: object) -> bool:
    return type(value) is int


def _domain(value: object, *, schema: bool = False,
            select_draft: bool = False) -> Literal["plain", "integral", "decimal"] | None:
    """Select the required keyword policy while checking conversion safety."""
    stack = [value]
    seen: set[int] = set()
    policy: Literal["plain", "integral", "decimal"] = "plain"
    excluded = _PYTHON_KEYWORDS
    if select_draft and type(value) is dict and value.get("$schema") == _DRAFT_2019:
        # The 2019-09 readers disagree about which members count as evaluated
        # after contains and schema-valued additionalProperties, even on success.
        excluded = excluded | {"unevaluatedItems", "unevaluatedProperties"}
    while stack:
        current = stack.pop()
        if type(current) in _PLAIN_SCALARS:
            # A conversion to float in decimal division can itself overflow.
            if type(current) is int and current.bit_length() > 1023:
                return None
            continue
        if type(current) is float:
            if schema or not abs(current) < 2**53:
                return None
            if current.is_integer():
                policy = "integral"
            continue
        if id(current) in seen:
            if schema:  # Serialization checks cycles in schemas separately.
                continue
            return None
        seen.add(id(current))
        if type(current) is dict:
            if any(type(key) is not str for key in current):
                return None
            if schema and not excluded.isdisjoint(current):
                return None
            if schema and "$schema" in current:
                draft = current.get("$schema")
                if current is not value or type(draft) is not str or draft not in _ROOT_DRAFTS:
                    return None
            # The compiled meta-schema does not check regex syntax in unused
            # definitions. Defer ambiguous strings to the Python schema check.
            if schema and isinstance(pattern := current.get("pattern"), str):
                try:
                    re.compile(pattern)
                except (re.PatternError, OverflowError, RecursionError):
                    return None
            if schema and type(divisor := current.get("multipleOf")) is float:
                if not math.isfinite(divisor) or divisor <= 0:
                    return None
                policy = "decimal"
                stack.extend(child for key, child in current.items() if key != "multipleOf")
                continue
            stack.extend(current.values())
        elif type(current) is list:
            stack.extend(current)
        else:
            return None
    return policy


class _StrictType:
    """Only needed when the instance contains a float that Rust counts as an integer."""

    def __init__(self, parent_schema: dict[str, Any], value: str | list[str],
                 schema_path: list[str | int]) -> None:
        names = [value] if isinstance(value, str) else value
        self._allowed = {kind for name in names for kind in _STRICT_TYPES[name]}

    def validate(self, instance: object) -> None:
        if type(instance) not in self._allowed:
            raise ValueError("wrong decoded type")


class _MultipleOf:
    """Keep binary division for float divisors, including inside conditional schemas."""

    def __init__(self, parent_schema: dict[str, Any], value: int | float,
                 schema_path: list[str | int]) -> None:
        self._divisor = value

    def validate(self, instance: object) -> None:
        if isinstance(instance, bool) or not isinstance(instance, (int, float)):
            return
        if isinstance(self._divisor, int):
            valid = instance % self._divisor == 0
        else:
            quotient = instance / self._divisor
            if math.isfinite(quotient):
                valid = quotient.is_integer()
            else:
                from fractions import Fraction

                valid = (Fraction(instance) / Fraction(self._divisor)).denominator == 1
        if not valid:
            raise ValueError("not a multiple")


class _PythonPattern:
    """Keep re.search semantics for pattern within a compiled schema."""

    def __init__(self, parent_schema: dict[str, Any], value: str,
                 schema_path: list[str | int]) -> None:
        self._pattern = re.compile(value)

    def validate(self, instance: object) -> None:
        if isinstance(instance, str) and self._pattern.search(instance) is None:
            raise ValueError("pattern did not match")


@lru_cache(maxsize=64)
def _compile(raw: str, *, select_draft: bool, strict_floats: bool,
             decimal: bool) -> CompiledValidator | None:
    from jsonschema_rs import Draft202012Validator, ReferencingError, validator_for

    try:
        # Strict readers bind a 2020-12 root even for older editor schemas. Sail
        # follows the declared draft. The policy is part of the compilation key.
        bind = validator_for if select_draft else Draft202012Validator
        keywords: dict[str, type[KeywordValidator]] = {"pattern": _PythonPattern}
        if strict_floats:
            keywords["type"] = _StrictType
        if decimal:
            keywords["multipleOf"] = _MultipleOf
        return bind(raw, offline=True, validate_formats=False, keywords=keywords)
    except (ReferencingError, TypeError, ValueError, OverflowError, RecursionError, re.PatternError):
        # The compilation can reject a schema with a reference that Python only
        # resolves when reached, or a construct Python accepts in its own dialect.
        return None


def _compiled_validator(schema: Mapping[str, Any] | bool, *,
                        select_draft: bool = False, strict_floats: bool = False) -> CompiledValidator | None:
    if type(schema) not in (dict, bool):
        return None
    policy = _domain(schema, schema=True, select_draft=select_draft)
    if policy is None:
        return None
    try:
        raw = json.dumps(schema, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        return None
    return _compile(raw, select_draft=select_draft, strict_floats=strict_floats, decimal=policy == "decimal")


def _native_verdict(compiled: CompiledValidator | None, instance: object) -> bool | None:
    """Return None when the caller needs a compatibility decision."""
    if compiled is None:
        return None
    try:
        return compiled.is_valid(instance)
    except (TypeError, ValueError, OverflowError, RecursionError):
        # Python also supports data the native binding cannot represent.
        return None


def _native_findings(schema: Mapping[str, Any] | bool, compiled: CompiledValidator | None,
                     instance: object, *,
                     resources: Mapping[str, Mapping[str, Any]] | None = None) -> list[Finding] | None:
    """Translate the entire rejection or ask the caller to replay it on Python."""
    if compiled is None:
        return None
    verdict = _native_verdict(compiled, instance)
    if verdict is None:
        return None
    if verdict:
        return []
    from vos.schema_diagnostics import translate

    try:
        # A missing finding must never turn a native rejection into acceptance.
        return translate(schema, instance, compiled.iter_errors(instance),
                         compiled=compiled, resources=resources) or None
    except (TypeError, ValueError, OverflowError, RecursionError):
        return None


@cache
def _validator_class() -> type[PythonValidator]:
    from jsonschema import Draft202012Validator, validators

    checker = Draft202012Validator.TYPE_CHECKER.redefine("integer", _is_integer)
    return validators.extend(Draft202012Validator, type_checker=checker)


def _python_validator(schema: Mapping[str, Any] | bool) -> PythonValidator:
    from referencing import Registry

    return _validator_class()(schema, registry=Registry())


class Validator:
    """Reuse bindings only while the reader owns the schema and all its children."""

    def __init__(self, schema: Mapping[str, Any] | bool, *, owned: bool, check_schema: bool) -> None:
        self._schema = schema
        self._owned = owned
        if check_schema and self._compiled is None:
            _validator_class().check_schema(schema)

    @cached_property
    def _snapshot(self) -> CompiledValidator | None:
        return _compiled_validator(self._schema)

    @property
    def _compiled(self) -> CompiledValidator | None:
        # Re-key the compilation cache by current contents after caller edits.
        return self._snapshot if self._owned else _compiled_validator(self._schema)

    @cached_property
    def _integral_snapshot(self) -> CompiledValidator | None:
        return _compiled_validator(self._schema, strict_floats=True)

    def _engine(self, instance: object) -> CompiledValidator | None:
        policy = _domain(instance)
        if policy is None:
            return None
        if policy == "integral":
            return self._integral_snapshot if self._owned else _compiled_validator(self._schema, strict_floats=True)
        return self._compiled

    @cached_property
    def _fallback(self) -> PythonValidator:
        return _python_validator(self._schema)

    @property
    def _python(self) -> PythonValidator:
        return self._fallback if self._owned else _python_validator(self._schema)

    def iter_errors(self, instance: object) -> Iterator[ValidationError]:
        """Retain full exception objects for callers inspecting Python-specific details."""
        if _native_verdict(self._engine(instance), instance) is True:
            return iter(())
        return iter(self._python.iter_errors(instance))

    def findings(self, instance: object) -> Iterator[Finding | ValidationError]:
        """Return the ordered paths and messages used by the tool readers."""
        native = _native_findings(self._schema, self._engine(instance), instance)
        if native is not None:
            return iter(native)
        return iter(self._python.iter_errors(instance))

    def is_valid(self, instance: object) -> bool:
        verdict = _native_verdict(self._engine(instance), instance)
        return self._python.is_valid(instance) if verdict is None else verdict


def strict_integer_validator(schema: Mapping[str, Any] | bool, *,
                             check_schema: bool = False, owned: bool = False) -> Validator:
    """Bind offline. Set owned only for a private schema that will never change."""
    return Validator(schema, owned=owned, check_schema=check_schema)


def config_errors(schema: Mapping[str, Any] | bool, instance: object) -> Iterator[Finding | ValidationError]:
    """Sail selects its own draft and allows integral floats in modern drafts."""
    if _domain(instance) is not None:
        native = _native_findings(schema, _compiled_validator(schema, select_draft=True), instance)
        if native is not None:
            return iter(native)
    from jsonschema.validators import validator_for
    from referencing import Registry

    validator = validator_for(schema)
    validator.check_schema(schema)
    return iter(validator(schema, registry=Registry()).iter_errors(instance))


@lru_cache(maxsize=64)
def _compiled_authored_schema(raw_text: str) -> Validator:
    schema = json.loads(raw_text, object_pairs_hook=unique_object)
    return strict_integer_validator(schema, check_schema=True, owned=True)


def _compatibility_errors() -> tuple[type[Exception], ...]:
    from jsonschema.exceptions import SchemaError
    from referencing.exceptions import Unresolvable

    return SchemaError, Unresolvable


@contextmanager
def schema_source(path: Path) -> Generator[None]:
    """Keep I/O and duplicate-member refusals independent of the compatibility packages."""
    try:
        yield
    except (OSError, ValueError) as error:
        problem = error
    except ModuleNotFoundError:
        raise
    except _compatibility_errors() as error:
        problem = error
    else:
        return
    raise ValueError(f"{path}: cannot read a valid schema: {problem}") from problem


def validate(schema_path: Path, value: object) -> None:
    """Validate against an authored schema and report every finding by data path."""
    with schema_source(schema_path):
        bound = _compiled_authored_schema(schema_path.read_text(encoding="utf-8"))
        errors = sorted(bound.findings(value), key=lambda error: error.json_path)
    if errors:
        raise ValueError(f"{schema_path}: " + "; ".join(
            f"{error.json_path}: {error.message}" for error in errors))
