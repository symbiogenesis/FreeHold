# SPDX-License-Identifier: Apache-2.0
"""Register layout refusals bind model coverage and the generated bit accessors."""

import hashlib
import json
from copy import deepcopy
from functools import cache
from pathlib import Path
from typing import Any

from tests.harness import Case, ensure, sandbox_tree
from vos import corpus, sailbundle, socmap
from vos import device_registers as regs


@cache
def _fixture() -> dict[str, str]:
    root = corpus.find_root()
    paths = (regs.DECLARATION, regs.SCHEMA, *regs.ARTIFACTS,
             socmap.COMPOSITION, sailbundle.BUNDLE, *regs.MODEL_SOURCES)
    return {relative: (root / relative).read_text(encoding="utf-8") for relative in paths}


def _review_layout(declaration: dict[str, Any]) -> str:
    declaration["reviewed_layout_sha256"] = regs.coverage_fingerprint(
        declaration["platform"], declaration["harness"])
    return json.dumps(declaration)


def _refused(tree: dict[str, str], expected: str) -> None:
    with sandbox_tree(tree) as root:
        try:
            regs.read(root)
        except regs.RegisterError as error:
            ensure(expected in str(error), f"wrong refusal: {error}")
        else:
            raise AssertionError(f"accepted defect requiring {expected!r}")


def _current_layout_and_shift_mutant() -> None:
    with sandbox_tree(_fixture()) as root:
        layout = regs.read(root)
        ensure(any(name == "trng_health_complete" and field.lsb == 32
                   for name, field in layout.fields), "health complete bit must be bound")
        ensure(any(name == "htif_tohost_exit_code" and field.lsb == 1 and field.width == 47
                   for name, field in layout.fields), "shifted exit status must have an explicit view")
        artifacts = regs.generated(root)
        for relative, text in artifacts.items():
            path = root / relative
            ensure(path.read_bytes() == text.encode("utf-8"),
                   f"schema migration changed generated {relative}")
        ensure(not regs.check(root), "fresh emission must agree")
        path = root / regs.RTL_ARTIFACT
        original = path.read_text(encoding="utf-8")
        changed = original.replace("TRNG_HEALTH_COMPLETE_SHIFT = 32", "TRNG_HEALTH_COMPLETE_SHIFT = 31")
        ensure(changed != original, "shift mutation must execute")
        path.write_text(changed, encoding="utf-8", newline="")
        ensure(regs.check(root) == [f"{regs.RTL_ARTIFACT}: differs from declared layouts"],
               "artifact-only shift must be rejected")


def _block_contract_projection() -> None:
    with sandbox_tree(_fixture()) as root:
        path = root / regs.BLOCK_CONTRACT
        layout = regs.read(root)
        original = path.read_text(encoding="utf-8")
        ack = "| `0x38` | `ACK` | WO |"
        ensure(ack in original, "the contract must carry the modeled ACK offset and access")
        for changed in ("| `0x40` | `ACK` | WO |", "| `0x38` | `ACK` | RW |"):
            path.write_text(original.replace(ack, changed), encoding="utf-8", newline="\n")
            ensure(regs.check(root) == [f"{regs.BLOCK_CONTRACT}: differs from declared layouts"],
                   "the contract refuses both an offset and an access change")
        prefix = "# Keep this authored line\n"
        damaged = original.replace(ack, "| `0x40` | `ACK` | WO |")
        path.write_text(prefix + damaged, encoding="utf-8", newline="\n")
        ensure(regs.render(root, regs.BLOCK_CONTRACT, layout) == prefix + original,
               "regeneration repairs the table without editing the authored text")
        begin, end = regs.BLOCK_TABLE_BEGIN, regs.BLOCK_TABLE_END
        before, _, table_and_end = original.partition(begin)
        table, _, after = table_and_end.partition(end)
        for malformed in (original.replace(begin, ""), original + begin,
                          before + end + table + begin + after):
            path.write_text(malformed, encoding="utf-8")
            try:
                regs.render(root, regs.BLOCK_CONTRACT, layout)
            except regs.RegisterError as error:
                ensure("one ordered block register table region" in str(error),
                       f"wrong malformed-region refusal: {error}")
            else:
                raise AssertionError("malformed block register table region accepted")
        path.write_text(original, encoding="utf-8")
        declaration = json.loads(_fixture()[regs.DECLARATION])
        data = next(register for register in declaration["platform"]["blkdev"]["registers"]
                    if register["name"] == "data")
        data.update(access="command", fields=[])
        (root / regs.DECLARATION).write_text(_review_layout(declaration), encoding="utf-8")
        try:
            regs.generated(root)
        except regs.RegisterError as error:
            ensure(str(error) == "blkdev.data: unsupported block register repetition",
                   f"wrong repeated-register refusal: {error}")
        else:
            raise AssertionError("repeated register with no field width accepted")


def _omitted_field_loses_review() -> None:
    tree = dict(_fixture())
    declaration = json.loads(tree[regs.DECLARATION])
    declaration["harness"]["htif"]["registers"][0]["fields"].pop()
    tree[regs.DECLARATION] = json.dumps(declaration)
    _refused(tree, "review complete field coverage")


def _invalid_layouts_refuse() -> None:
    for defect in ("overlap", "outside", "duplicate", "view", "shift", "bit_width", "offset", "unbound", "empty"):
        tree = dict(_fixture())
        declaration = json.loads(tree[regs.DECLARATION])
        register = declaration["harness"]["htif"]["registers"][0]
        if defect == "overlap":
            # Identical binding still matches; overlap is a separate structural check.
            field = dict(register["fields"][0])
            field["name"] = "duplicate_payload"
            register["fields"].append(field)
            expected = "overlapping fields"
        elif defect == "outside":
            register["fields"][0]["width"] = 65
            expected = "outside the 64-bit word"
        elif defect == "duplicate":
            register["fields"].append(register["fields"][0])
            expected = "field declared twice"
        elif defect == "view":
            declaration["platform"]["trng"]["registers"][1]["views"] = register["views"][:1]
            expected = "view extends outside declared fields"
        elif defect == "shift":
            declaration["platform"]["trng"]["registers"][1]["fields"][0]["lsb"] = 1
            expected = "unshifted source field must start at bit zero"
        elif defect == "bit_width":
            next(view for view in register["views"] if view["name"] == "exit_flag")["width"] = 2
            expected = "single-bit source binding must have width one"
        elif defect == "offset":
            register["offset"] = 8
            expected = "base-relative source binding must have offset zero"
        elif defect == "unbound":
            register["bindings"] = []
            expected = ".bindings"
        else:
            register["bindings"][0]["contains"] = "// only a comment"
            expected = "model binding contains no source tokens"
        tree[regs.DECLARATION] = _review_layout(declaration)
        _refused(tree, expected)


def _new_aperture_and_duplicate_key_refuse() -> None:
    tree = dict(_fixture())
    tree[socmap.COMPOSITION] = tree[socmap.COMPOSITION].replace(
        '"platform": {', '"platform": { "new_device": { "supported": true, "base": 0 },', 1)
    _refused(tree, "device coverage differs")
    tree = dict(_fixture())
    tree[regs.DECLARATION] = tree[regs.DECLARATION].replace('"schema": 1', '"schema": 1, "schema": 1', 1)
    _refused(tree, "duplicate declaration key schema")


def _source_drift_refuses() -> None:
    tree = dict(_fixture())
    tree[regs.PLATFORM] = tree[regs.PLATFORM].replace("0x0000000100000000", "0x0000000080000000")
    _refused(tree, "model bundle is stale")
    bundle = json.loads(tree[sailbundle.BUNDLE])
    source_key = next(key for key in bundle["hashes"] if key.endswith("sys/platform.sail"))
    bundle["hashes"][source_key]["md5"] = hashlib.md5(tree[regs.PLATFORM].encode(), usedforsecurity=False).hexdigest()
    body = bundle["functions"]["trng_load"]["function"]["body"]
    body["contents"] = body["contents"].replace("0x0000000100000000", "0x0000000080000000")
    tree[sailbundle.BUNDLE] = json.dumps(bundle)
    _refused(tree, "MMIO body changed")
    declaration = json.loads(tree[regs.DECLARATION])
    declaration["reviewed_functions"]["trng_load"] = regs.fingerprint(body["contents"])
    tree[regs.DECLARATION] = json.dumps(declaration)
    _refused(tree, "declared layout does not match trng_load")


def _uart_binding() -> None:
    tree = dict(_fixture())
    declaration = json.loads(tree[regs.DECLARATION])
    uart = declaration["platform"]["uart"]["registers"]
    uart[0]["fields"][0]["lsb"] = 6
    tree[regs.DECLARATION] = _review_layout(declaration)
    _refused(tree, "declared layout does not match UART_TXFULL_BIT")
    tree = dict(_fixture())
    tree[regs.UART] = tree[regs.UART].replace("value[7..0]", "value[8..1]")
    _refused(tree, "model bundle is stale")


def _declaration_schema_refusals() -> None:
    original = json.loads(_fixture()[regs.DECLARATION])
    mutations: list[object] = [None, [], dict(original, schema=True),
                               dict(original, schema=1.0), dict(original, extra="unread")]
    for key in original:
        missing = deepcopy(original)
        del missing[key]
        mutations.append(missing)
    register = ("harness", "htif", "registers", 0)
    field = (*register, "fields", 0)
    binding = (*field, "bindings", 0)
    changes: list[tuple[tuple[str | int, ...], object]] = [
        (("harness",), {}), (("platform", "Upper"), original["harness"]["htif"]),
        (("harness", "htif", "kind"), "unknown"),
        (("harness", "htif", "rationale"), "\t"),
        (("harness", "htif", "registers"), []),
        ((*register, "name"), "name\n"), ((*register, "name"), "Upper"),
        ((*register, "offset"), True), ((*register, "offset"), 0.0),
        ((*register, "offset"), -8), ((*register, "offset"), 1), ((*register, "offset"), 4),
        (("platform", "clint", "registers", 0, "offset"), 4),
        (("platform", "uart", "registers", 0, "offset"), 2),
        ((*register, "access"), "unknown"), ((*register, "repeat"), " "),
        ((*register, "fields"), []), ((*register, "access"), "command"),
        ((*register, "views"), None), ((*register, "extra"), "unread"),
        ((*field, "name"), "name\n"), ((*field, "lsb"), -1),
        ((*field, "lsb"), False), ((*field, "lsb"), 0.0),
        ((*field, "width"), 0), ((*field, "width"), True),
        ((*field, "width"), 1.0), ((*field, "extra"), "unread"),
        ((*binding, "kind"), "unknown"), ((*binding, "contains"), " "),
        ((*binding, "symbol"), None), ((*binding, "extra"), "unread"),
    ]
    for keys, value in changes:
        changed = deepcopy(original)
        node = changed
        for key in keys[:-1]:
            node = node[key]
        node[keys[-1]] = value
        mutations.append(changed)
    with sandbox_tree(_fixture()) as root:
        for mutation in mutations:
            (root / regs.DECLARATION).write_text(json.dumps(mutation), encoding="utf-8")
            try:
                regs.read(root)
            except regs.RegisterError as error:
                ensure(Path(regs.SCHEMA).name in str(error), f"shape refusal bypassed schema: {error}")
            else:
                raise AssertionError(f"accepted malformed declaration: {mutation!r}")


def _missing_or_malformed_schema_refuses() -> None:
    tree = dict(_fixture())
    del tree[regs.SCHEMA]
    _refused(tree, "cannot read a valid schema")
    for invalid in ('{"type": 17}', '{"type": "object", "type": "object"}',
                    '{"$ref": "https://example.invalid/unfetched.json"}'):
        tree[regs.SCHEMA] = invalid
        _refused(tree, "cannot read a valid schema")


def cases() -> list[Case]:
    return [Case("current-layout-and-shift-mutant", _current_layout_and_shift_mutant),
            Case("block-contract-projection", _block_contract_projection),
            Case("omitted-field-loses-review", _omitted_field_loses_review),
            Case("invalid-layouts-refuse", _invalid_layouts_refuse),
            Case("new-aperture-and-duplicate-key-refuse", _new_aperture_and_duplicate_key_refuse),
            Case("source-drift-refuses", _source_drift_refuses),
            Case("uart-binding", _uart_binding),
            Case("declaration-schema-refusals", _declaration_schema_refusals),
            Case("missing-or-malformed-schema-refuses", _missing_or_malformed_schema_refuses)]
