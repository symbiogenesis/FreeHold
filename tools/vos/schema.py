# SPDX-License-Identifier: Apache-2.0
"""Offline JSON Schema validation with exact Python integer and regex semantics."""

import json
import re
from collections.abc import Iterator, Mapping
from functools import cache, cached_property, lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from vos.jsonutil import unique_object

if TYPE_CHECKING:
    from jsonschema.exceptions import ValidationError
    from jsonschema.protocols import Validator as PythonValidator
    from jsonschema_rs import Validator as CompiledValidator


_DRAFT = "https://json-schema.org/draft/2020-12/schema"
_ROOT_DRAFTS = {
    _DRAFT, "https://json-schema.org/draft/2019-09/schema",
    "http://json-schema.org/draft-07/schema#", "http://json-schema.org/draft-06/schema#",
    "http://json-schema.org/draft-04/schema#",
}
_PLAIN_SCALARS = {bool, int, str, type(None)}
_PYTHON_KEYWORDS = {"$recursiveRef", "patternProperties"}


def _is_integer(checker: object, value: object) -> bool:
    return type(value) is int


def _compiled_domain(value: object, *, schema: bool = False, integral_floats: bool = False) -> bool:
    """Keep non-JSON values, ambiguous numbers and mixed dialects on the Python path."""
    stack = [value]
    seen: set[int] = set()
    while stack:
        current = stack.pop()
        if type(current) in _PLAIN_SCALARS:
            continue
        if type(current) is float:
            # Keep decimal constraints (especially multipleOf) in Python. With integer
            # constraints, only a whole float can satisfy a mathematical integer test.
            if schema or not abs(current) < 2**53 or (current.is_integer() and not integral_floats):
                return False
            continue
        if id(current) in seen:
            if schema:  # Serialization checks cycles in schemas separately.
                continue
            return False
        seen.add(id(current))
        if type(current) is dict:
            if any(type(key) is not str for key in current):
                return False
            if schema and not _PYTHON_KEYWORDS.isdisjoint(current):
                return False
            if schema and "$schema" in current:
                draft = current.get("$schema")
                if current is not value or type(draft) is not str or draft not in _ROOT_DRAFTS:
                    return False
            # The compiled meta-schema does not check regex syntax in unused
            # definitions. Defer ambiguous strings to the Python schema check.
            if schema and isinstance(pattern := current.get("pattern"), str):
                try:
                    re.compile(pattern)
                except (re.PatternError, OverflowError, RecursionError):
                    return False
            stack.extend(current.values())
        elif type(current) is list:
            stack.extend(current)
        else:
            return False
    return True


class _PythonPattern:
    """Keep re.search semantics for pattern within a compiled schema."""

    def __init__(self, parent_schema: dict[str, Any], value: str,
                 schema_path: list[str | int]) -> None:
        self._pattern = re.compile(value)

    def validate(self, instance: object) -> None:
        if isinstance(instance, str) and self._pattern.search(instance) is None:
            raise ValueError("pattern did not match")


@lru_cache(maxsize=64)
def _compile(raw: str, *, select_draft: bool) -> CompiledValidator | None:
    from jsonschema_rs import Draft202012Validator, ReferencingError, validator_for

    try:
        # Strict readers bind a 2020-12 root even for older editor schemas. Sail
        # follows the declared draft. The policy is part of the compilation key.
        bind = validator_for if select_draft else Draft202012Validator
        return bind(raw, offline=True, validate_formats=False, keywords={"pattern": _PythonPattern})
    except (ReferencingError, TypeError, ValueError, OverflowError, RecursionError, re.PatternError):
        # The compilation can reject a schema with a reference that Python only
        # resolves when reached, or a construct Python accepts in its own dialect.
        return None


def _compiled_validator(schema: Mapping[str, Any] | bool, *,
                        select_draft: bool = False) -> CompiledValidator | None:
    if type(schema) not in (dict, bool) or not _compiled_domain(schema, schema=True):
        return None
    try:
        raw = json.dumps(schema, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        return None
    return _compile(raw, select_draft=select_draft)


def _native_verdict(compiled: CompiledValidator | None, instance: object, *,
                    integral_floats: bool = False) -> bool | None:
    """Return None when the caller needs a compatibility decision."""
    if compiled is None or not _compiled_domain(instance, integral_floats=integral_floats):
        return None
    try:
        return compiled.is_valid(instance)
    except (TypeError, ValueError, OverflowError, RecursionError):
        # Python also supports data the native binding cannot represent.
        return None


def _accepted(compiled: CompiledValidator | None, instance: object) -> bool:
    """Draft-selected readers need Python diagnostics after a native rejection."""
    return _native_verdict(compiled, instance, integral_floats=True) is True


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
    def _fallback(self) -> PythonValidator:
        return _python_validator(self._schema)

    @property
    def _python(self) -> PythonValidator:
        return self._fallback if self._owned else _python_validator(self._schema)

    def iter_errors(self, instance: object) -> Iterator[ValidationError]:
        if _native_verdict(self._compiled, instance) is True:
            return iter(())
        return iter(self._python.iter_errors(instance))

    def is_valid(self, instance: object) -> bool:
        verdict = _native_verdict(self._compiled, instance)
        return self._python.is_valid(instance) if verdict is None else verdict


def strict_integer_validator(schema: Mapping[str, Any] | bool, *,
                             check_schema: bool = False, owned: bool = False) -> Validator:
    """Bind offline. Set owned only for a private schema that will never change."""
    return Validator(schema, owned=owned, check_schema=check_schema)


def config_errors(schema: Mapping[str, Any] | bool, instance: object) -> Iterator[ValidationError]:
    """Sail selects its own draft and allows integral floats in modern drafts."""
    if _accepted(_compiled_validator(schema, select_draft=True), instance):
        return iter(())
    from jsonschema.validators import validator_for
    from referencing import Registry

    validator = validator_for(schema)
    validator.check_schema(schema)
    return iter(validator(schema, registry=Registry()).iter_errors(instance))


@lru_cache(maxsize=64)
def _compiled_authored_schema(raw_text: str) -> Validator:
    schema = json.loads(raw_text, object_pairs_hook=unique_object)
    return strict_integer_validator(schema, check_schema=True, owned=True)


def schema_errors() -> tuple[type[Exception], ...]:
    """Load compatibility exceptions only when handling a schema failure."""
    from jsonschema.exceptions import SchemaError
    from referencing.exceptions import Unresolvable

    return OSError, ValueError, SchemaError, Unresolvable


def validate(schema_path: Path, value: object) -> None:
    """Validate against an authored schema and report every finding by data path."""
    try:
        bound = _compiled_authored_schema(schema_path.read_text(encoding="utf-8"))
        errors = sorted(bound.iter_errors(value), key=lambda error: error.json_path)
    except schema_errors() as error:
        raise ValueError(f"{schema_path}: cannot read a valid schema: {error}") from error
    if errors:
        raise ValueError(f"{schema_path}: " + "; ".join(
            f"{error.json_path}: {error.message}" for error in errors))
