# SPDX-License-Identifier: Apache-2.0
"""The configuration decoder, held to its absent-answers-None contract.

`config` is the one decoder over the model's configuration, and every check
group that reads a figure stands on three promises here: an absent or broken
file answers `None` rather than raising, the key-set walk recognizes a *value*
by shape and never by leaf name, and the per-process parse memo still sees an
edit whose mtime moved. The corner pinned hardest is `_is_value`, because the
failure mode of widening it is a run that still prints "key sets agree".
"""

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import config
from vos.jsonc import Json


def _value_contract() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        absent = Path(td) / "nowhere.json"
        ensure(config.value(absent, "a") is None, "an absent file must answer None")
        ensure(config.integer(absent, "a") is None,
               "integer over an absent file must answer None")

        broken = Path(td) / "broken.json"
        broken.write_text("{ not json", encoding="utf-8")
        ensure(config.value(broken, "a") is None,
               "an unparseable file must answer None, not raise")

        good = Path(td) / "good.json"
        good.write_text('{"a": {"b": 1}}', encoding="utf-8")
        ensure(config.value(good, "a", "b") == 1, "a keyed value must be found")
        ensure(config.value(good) == {"a": {"b": 1}},
               "no keys at all names the whole configuration")
        ensure(config.value(good, "a", "missing") is None,
               "a key that is not there must answer None")
        ensure(config.value(good, "a", "b", "deeper") is None,
               "a key path running past a leaf must answer None")


def _integer_excludes_bool() -> None:
    # `True` is an `int` in Python and a boolean in the configuration, so the
    # narrowing excludes it by name.
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        path = Path(td) / "c.json"
        path.write_text('{"flag": true, "n": 3, "s": "4"}', encoding="utf-8")
        ensure(config.value(path, "flag") is True,
               "value must still answer the boolean itself")
        ensure(config.integer(path, "flag") is None,
               "integer must exclude a boolean, True being an int in Python")
        ensure(config.integer(path, "n") == 3, "a whole number must narrow through")
        ensure(config.integer(path, "s") is None, "a string of digits is not an integer")


def _is_value_shapes() -> None:
    # The two shapes are an option and a bitvector literal, recognized by shape
    # and never by leaf name: a dict merely *called* `value` is surface a cut can
    # delete, and dropping it from the walk is how "key sets agree" goes blind.
    ensure(config._is_value({"len": 64, "value": "0x0"}),
           "a bitvector literal is one value")
    ensure(config._is_value({"Some": "SecondClass"}), "a Some option is one value")
    ensure(config._is_value({"None": None}), "a None option is one value")
    ensure(not config._is_value({}), "an empty dict is not a value")
    ensure(not config._is_value({"value": "0x0"}),
           "a bare key named value is surface, not a value: leaf-name matching "
           "is the exclusion that widens on its own")
    ensure(not config._is_value({"len": 64, "value": "0x0", "extra": 1}),
           "a widened literal shape is surface again")
    ensure(not config._is_value([1, 2]), "a non-dict is not a value")


# The walk fixture: one option, one bitvector literal, one dict merely named
# like a value's key, and one list the walk must not enter.
_NODE: Json = {"opt": {"Some": 5}, "bits": {"len": 8, "value": "0xff"},
               "plain": {"value": 1}, "regions": [1, {"a": 2}]}


def _keys_and_flat() -> None:
    ensure(config.keys(_NODE) == {"opt", "bits", "plain", "plain.value", "regions"},
           f"keys walked to {sorted(config.keys(_NODE))}: values must not be "
           f"descended, a value-named leaf must be, and lists are never entered")
    ensure(config.flat(_NODE) == {"opt": {"Some": 5},
                                  "bits": {"len": 8, "value": "0xff"},
                                  "plain.value": 1, "regions": [1, {"a": 2}]},
           f"flat gave {config.flat(_NODE)}: a value and a list are each one leaf")
    ensure(config.flat(5) == {"": 5},
           "flat on a non-dict root is the empty key naming the root")


def _flat_of_contract() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        ensure(config.flat_of(Path(td) / "nowhere.json") == {},
               "flat_of over an absent file must answer empty")
        broken = Path(td) / "broken.json"
        broken.write_text("{ not json", encoding="utf-8")
        ensure(config.flat_of(broken) == {},
               "flat_of over an unparseable file must answer empty")
        good = Path(td) / "good.json"
        good.write_text('{"a": {"b": 1}}', encoding="utf-8")
        ensure(config.flat_of(good) == {"a.b": 1}, "flat_of must flatten a real file")


def _disappearing_file_contract() -> None:
    # The file can disappear after the presence check, before either stat or
    # the decoder opens it. It is still absent for both readers.
    load = config.jsonc.load
    is_file = Path.is_file

    def disappear_before_read(path: str | Path) -> Json:
        Path(path).unlink()
        return load(path)

    def disappear_before_stat(path: Path) -> bool:
        present = is_file(path)
        path.unlink()
        return present

    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        path = Path(td) / "c.json"
        for stage in ("stat", "read"):
            hook = (patch.object(Path, "is_file", disappear_before_stat) if stage == "stat"
                    else patch.object(config.jsonc, "load", side_effect=disappear_before_read))
            with hook:
                path.write_text('{"a": 1}', encoding="utf-8")
                ensure(config.value(path, "a") is None,
                       f"a file disappearing before value's {stage} must answer None")
                path.write_text('{"a": 1}', encoding="utf-8")
                ensure(config.flat_of(path) == {},
                       f"a file disappearing before flat_of's {stage} must answer empty")


def _compare_keys_both_directions() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        left = Path(td) / "left.json"
        right = Path(td) / "right.json"
        left.write_text('{"common": {"x": 1}, "left_only": 2}', encoding="utf-8")
        right.write_text('{"common": {"x": 9}, "right_only": 3}', encoding="utf-8")
        code, out = config.compare_keys(left, right)
        ensure(code == 1, "a key on one side only is a finding")
        ensure(out == [f"only in {left}:", "  left_only",
                       f"only in {right}:", "  right_only"],
               f"the report must name both directions, got {out}")

        code, out = config.compare_keys(left, left)
        ensure(code == 0, "one file against itself must agree")
        ensure(out == ["key sets agree (3 keys)"],
               f"agreement is one line with the count, got {out}")


def _memo_sees_mtime() -> None:
    # A rewrite whose mtime moved must be reread. The bump is
    # explicit `os.utime` because a same-instant rewrite is below the filesystem
    # clock's resolution, and that case is deliberately not promised.
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        path = Path(td) / "c.json"
        path.write_text('{"k": 1}', encoding="utf-8")
        ensure(config.value(path, "k") == 1, "the first parse must answer the file")
        stamp = path.stat().st_mtime_ns
        path.write_text('{"k": 2}', encoding="utf-8")
        os.utime(path, ns=(stamp + 1_000_000_000, stamp + 1_000_000_000))
        ensure(config.value(path, "k") == 2,
               "an mtime-visible rewrite must be re-read, not served from the memo")


def _memo_reuses_successful_parses() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        path = Path(td) / "c.json"
        path.write_text('{"k": 1}', encoding="utf-8")
        with patch.object(config.jsonc, "load", wraps=config.jsonc.load) as load:
            ensure(config.value(path, "k") == 1, "value must read the configuration")
            ensure(config.flat_of(path) == {"k": 1}, "flat_of must read the same data")
            ensure(load.call_count == 1, "queries of one unchanged file must share a parse")

        path.write_text("{ not json", encoding="utf-8")
        with patch.object(config.jsonc, "load", wraps=config.jsonc.load) as load:
            ensure(config.value(path) is None, "a broken configuration must answer None")
            ensure(config.flat_of(path) == {}, "a broken configuration has no leaves")
            ensure(load.call_count == 2, "failed parses must be retried")


def _memo_sees_changes_with_preserved_mtime() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        path = Path(td) / "c.json"
        path.write_text('{"k": 1}', encoding="utf-8")
        ensure(config.value(path, "k") == 1, "the first parse must answer the file")
        stat = path.stat()

        path.write_text('{"k": 200}', encoding="utf-8")
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        ensure(config.value(path, "k") == 200,
               "a different size must invalidate a parse even with its mtime restored")

        replacement = Path(td) / "replacement.json"
        replacement.write_text('{"k": 300}', encoding="utf-8")
        os.utime(replacement, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        replacement.replace(path)
        ensure(config.value(path, "k") == 300,
               "an atomic replacement must invalidate a parse with equal size and mtime")


def _undeclared_walk() -> None:
    # The back-direction of validate: recurse under a literal "properties" and into
    # every allOf member, leave anyOf/oneOf combinators alone, and name every config
    # key the schema does not declare, once. "e" is Sail 0.20.2's shape for a struct
    # read at two sites: an allOf whose option values carry no additionalProperties,
    # so a misspelt "Some" passes plain validation (sail-riscv #1850).
    option: Json = {"type": "object", "properties": {"Some": {}, "None": {}},
                    "minProperties": 1, "maxProperties": 1}
    site: Json = {"properties": {"f": option}, "additionalProperties": False}
    schema: Json = {"properties": {"a": {"properties": {"b": {}}},
                                   "c": {"anyOf": [{"properties": {"x": {}}}]},
                                   "e": {"allOf": [site, site]}}}
    cfg: Json = {"a": {"b": 1, "z": 2}, "c": {"x": 1}, "e": {"f": {"Sme": 1}}, "d": 3}
    ensure(config._undeclared(cfg, schema) == ["a/z", "e/f/Sme", "d"],
           f"_undeclared found {config._undeclared(cfg, schema)}: it must descend "
           f"declared properties and allOf members, skip anyOf/oneOf, and name the "
           f"three stray keys once each")


def _split_declarations() -> None:
    left: dict[str, Json] = {"properties": {"left": {"type": "integer"}}}
    right: dict[str, Json] = {"properties": {"right": {}}}
    schema: Json = {
        "properties": {"root": {}, "pair": left},
        "allOf": [{"properties": {"other": {}, "pair": right}},
                  {"allOf": [{"properties": {"pair": left}}]}],
    }
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        spec, cfg = Path(td) / "schema.json", Path(td) / "config.json"
        spec.write_text(json.dumps(schema), encoding="utf-8")
        cfg.write_text('{"root":1,"pair":{"left":1,"right":2},"other":3}', encoding="utf-8")
        code, lines = config.validate(spec, cfg)
        ensure(code == 0, f"all conjuncts contribute declarations at each level: {lines}")

        cfg.write_text('{"pair":{"extra":0,"left":1,"right":2},"typo":1}', encoding="utf-8")
        code, lines = config.validate(spec, cfg)
        ensure(code == 1 and lines == [
            f"UNDECLARED CONFIG KEY {key}: not in the regenerated schema"
            for key in ("pair/extra", "typo")],
            f"report stray keys once in configuration order: {lines}")

        # A declaration in a sibling cannot override a closed object's constraints.
        spec.write_text(json.dumps({"allOf": [left, {**right, "additionalProperties": False}]}),
                        encoding="utf-8")
        cfg.write_text('{"left":1,"right":2}', encoding="utf-8")
        code, lines = config.validate(spec, cfg)
        ensure(code == 1 and len(lines) == 1 and lines[0].startswith("SCHEMA MISMATCH at <root>"),
               f"ordinary validation must still enforce each conjunct: {lines}")


def _schema_policy() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        spec, cfg = Path(td) / "schema.json", Path(td) / "config.json"
        cfg.write_text('{"count": 1.0}', encoding="utf-8")
        integer = {"properties": {"count": {"type": "integer"}}}
        spec.write_text(json.dumps(integer), encoding="utf-8")
        ensure(config.validate(spec, cfg)[0] == 0, "Sail permits whole-valued floats")
        spec.write_text(json.dumps(integer | {"$schema": "http://json-schema.org/draft-04/schema#"}),
                        encoding="utf-8")
        code, lines = config.validate(spec, cfg)
        ensure(code == 1 and lines == ["SCHEMA MISMATCH at count: 1.0 is not of type 'integer'"],
               f"Sail lost its draft selection or diagnostic path: {lines}")

        external = Path(td) / "external.json"
        external.write_text("true", encoding="utf-8")
        for content in ("null", json.dumps({"$ref": external.as_uri()}),
                        '{"type":"integer","type":"object"}',
                        '{"$defs":{"unused":{"pattern":"["}}}'):
            spec.write_text(content, encoding="utf-8")
            code, lines = config.validate(spec, cfg)
            ensure(code == 1 and str(spec) in lines[0] and "cannot read a valid schema" in lines[0],
                   f"invalid or external configuration schema accepted: {content!r}, {lines!r}")


def cases() -> list[Case]:
    return [
        Case("value-contract", _value_contract),
        Case("integer-excludes-bool", _integer_excludes_bool),
        Case("is-value-shapes", _is_value_shapes),
        Case("keys-and-flat", _keys_and_flat),
        Case("flat-of-contract", _flat_of_contract),
        Case("disappearing-file-contract", _disappearing_file_contract),
        Case("compare-keys-both-directions", _compare_keys_both_directions),
        Case("memo-sees-mtime", _memo_sees_mtime),
        Case("memo-reuses-successful-parses", _memo_reuses_successful_parses),
        Case("memo-sees-changes-with-preserved-mtime", _memo_sees_changes_with_preserved_mtime),
        Case("undeclared-walk", _undeclared_walk),
        Case("split-property-declarations", _split_declarations),
        Case("offline-draft-and-number-policy", _schema_policy),
    ]
