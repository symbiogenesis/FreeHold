# SPDX-License-Identifier: Apache-2.0
"""Exercise [indexed staging](../holdfast/Stage.hf) before descriptor decoding."""

import json
import subprocess
from pathlib import Path
from typing import Any, Final

from vos import holdfast_handoff_census, receipts
from vos.jsonutil import unique_object

SOURCE: Final = "tools/holdfast/Stage.hf"
_RECEIPT: Final = "63d516f665fd38ad68ed10ecc6a7d4044017b05c6b217468aa06d52d13ac2d4b"
_TYPED_RECEIPT: Final = "a6faf34ebefa93e06e82dd4dc6afb913defbeaddaf5d837b98632309cbec5407"
_FILL: Final = "(*octet) = (unsigned char)(0U);"
_COPY: Final = "(*item) = holdfast_span_read(backing, src, i);"
_READ: Final = "holdfast_span_read(backing, src, i)"
_LOAD: Final = "return backing[s->cursor + idx];"
_CONTROLS: Final = ("skip_fill", "wrong_byte", "repeat_read")
_DRIVER: Final = r"""
#include <limits.h>
#include <stdio.h>

int main(void) {
    for (unsigned long order = 0; order < 2; ++order) {
        for (unsigned long d = 0; d <= 4; ++d) {
            for (unsigned long s = 0; s <= 4; ++s) {
                for (unsigned long n = 0; n <= 6; ++n) {
                    const unsigned long count = n == 6 ? ULONG_MAX : n;
                    const unsigned long a = order ? s + 1 : 1;
                    const unsigned long b = order ? 1 : d + 1;
                    struct holdfast_span_byte dst = { .base=a, .cursor=a, .length=d,
                        .tag=1, .perm_read=1, .perm_write=1 };
                    struct holdfast_span_byte src = { .base=b, .cursor=b, .length=s,
                        .tag=1, .perm_read=1 };
                    unsigned char bank[10] = {0};
                    for (unsigned long k = 0; k < sizeof bank; ++k) {
                        bank[k] = (unsigned char)(0x41U + k);
                    }
                    const int result = StageInto(bank, &dst, &src, count);
                    printf("=%d/", result);
                    for (unsigned long k = 0; k < sizeof bank; ++k) {
                        printf("%02x", (unsigned int)bank[k]);
                    }
                    putchar('\n');
                }
            }
        }
    }
    return 0;
}
"""


def _expected(*, trace: bool, defect: str = "") -> bytes:
    lines = []
    for reverse in (False, True):
        for capacity in range(5):
            for extent in range(5):
                dst, src = (1 + extent, 1) if reverse else (1, 1 + capacity)
                for count in (*range(6), 2**64 - 1):
                    bank = bytearray(b"ABCDEFGHIJ")
                    fits = count <= min(capacity, extent)
                    events = []
                    if defect != "skip_fill":
                        bank[dst:dst + capacity] = bytes(capacity)
                        events.extend(f"W{dst + i}" for i in range(capacity))
                    if fits:
                        for i in range(count):
                            events.append(f"R{src + i}")
                            events.append(f"W{dst + i}")
                            bank[dst + i] = bank[src + i] ^ int(defect == "wrong_byte")
                        if count and defect == "repeat_read":
                            events.append(f"R{src}")
                    lines.append(("".join(events) if trace else "") + f"={int(fits)}/{bank.hex()}\n")
    return "".join(lines).encode("ascii")


def _instrument(code: str, defect: str) -> str:
    if any(code.count(site) != 1 for site in (_FILL, _COPY, _LOAD)):
        raise ValueError("indexed staging access sites changed")
    fill = "" if defect == "skip_fill" else 'printf("W%lu", (unsigned long)(octet - backing)); ' + _FILL
    load = ('printf("R%lu", s->cursor + idx); '
            'return ((const volatile unsigned char *)backing)[s->cursor + idx];')
    copy = f"const unsigned char loaded = {_READ}; "
    if defect == "repeat_read":
        body, end, suffix = code.rpartition("return 1;")
        if not end or suffix.strip() != "}":
            raise ValueError("indexed staging success exit changed")
        code = body + "if (count) { (void)holdfast_span_read(backing, src, 0UL); } " + end + suffix
    copy += 'printf("W%lu", (unsigned long)(item - backing)); '
    copy += "(*item) = loaded ^ 1U;" if defect == "wrong_byte" else "(*item) = loaded;"
    return "#include <stdio.h>\n" + code.replace(_FILL, fill).replace(_COPY, copy).replace(_LOAD, load)


def _receipt(root: Path, raw: bytes, revision: str) -> dict[str, Any]:
    expected = _TYPED_RECEIPT if holdfast_handoff_census.requires_packet_success(revision) else _RECEIPT
    if receipts.digest_bytes(raw) != expected:
        raise ValueError("indexed staging lowering receipt changed")
    report = json.loads(raw, object_pairs_hook=unique_object)
    if report["source_sha256"] != receipts.digest(root / SOURCE):
        raise ValueError("indexed staging source changed")
    return report


def verify_index(root: Path, revision: str, index: object) -> dict[str, int]:
    """Compare the native parser's types and control operands with the reviewed staging source."""
    source = (root / SOURCE).read_bytes()
    if (not isinstance(index, dict) or type(index.get("schema")) is not int or index["schema"] != 1
            or index.get("scope") != "holdfast-surface-index-host-c11"
            or index.get("source_sha256") != receipts.digest_bytes(source)):
        raise ValueError("staging surface index or source differs")
    inputs = {
        "source_sha256": "Pure.hf", "declaration_source_sha256": "Declarations.hf",
        "type_source_sha256": "Types.hf", "driver_sha256": "pure_driver.c",
        "link_sha256": "declarations_driver.c", "type_driver_sha256": "types_driver.c",
    }
    native = index.get("native")
    reviewed = holdfast_handoff_census.reviewed_sources(revision)
    if not isinstance(native, dict) or any(
        native.get(key) != reviewed[f"tools/toolchain/parser/{path}"] for key, path in inputs.items()
    ):
        raise ValueError("staging native parser inputs differ")

    def span(text: bytes, start: int = 0) -> list[int]:
        offset = source.index(text, start)
        return [offset, offset + len(text)]

    types: list[dict[str, Any]] = []

    def add(kind: str, text: bytes, parent: int | None = None, *, prefix: bytes = b"") -> int:
        start = 0 if parent is None else types[parent]["span"][0]
        position = span(prefix + text, start)
        position[0] += len(prefix)
        types.append({"kind": kind, "parent": parent, "span": position})
        return len(types) - 1

    add("type", b"bool")
    for mode in (b"ref", b"in"):
        parameter = add("modified_type", mode + b" Span<byte>")
        container = add("type", b"Span<byte>", parameter)
        add("type", b"byte", container)
    add("type", b"usize")
    for name, suffix in ((b"octet", b""), (b"item", b", let i")):
        binding = add("iteration_binding", b"foreach (ref " + name + suffix)
        add("iteration_ref", b"ref", binding)
        add("iteration_name", name, binding)
        if suffix:
            add("iteration_index", b"i", binding, prefix=b"let ")

    def expression(operand: bytes, bounds: list[int]) -> list[dict[str, Any]]:
        start = bounds[0]
        if operand == b"!fits":
            return [
                {"kind": "name", "children": [], "span": span(b"fits", start)},
                {"kind": "unary", "children": [0], "span": bounds, "token": span(b"!", start)},
            ]
        if operand == b"i >= count":
            return [
                {"kind": "name", "children": [], "span": span(name, start)} for name in (b"i", b"count")
            ] + [{"kind": "binary", "children": [0, 1], "span": bounds, "token": span(b">=", start)}]
        return [{"kind": "bool", "children": [], "span": bounds}]

    controls = []
    for kind, statement, operand in (
        ("if", b"if (!fits)", b"!fits"), ("return", b"return false;", b"false"),
        ("if", b"if (i >= count)", b"i >= count"), ("break", b"break;", None),
        ("return", b"return true;", b"true"),
    ):
        extent = span(statement)
        row: dict[str, Any] = {"kind": kind, "span": extent, "operand": None}
        if operand is not None:
            bounds = span(operand, extent[0])
            row["operand"] = bounds
            if holdfast_handoff_census.requires_control_expressions(revision):
                row["expression"] = expression(operand, bounds)
        controls.append(row)
    for key, expected in (("types", types), ("controls", controls)):
        if json.dumps(index.get(key), sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError(f"staging surface {key} differ")
    return {"bindings": sum(t["kind"] == "iteration_binding" for t in types), "controls": len(controls)}


def checked_lowering(root: Path, raw: bytes, lowered: bytes, *, revision: str) -> str:
    """Bind the exact bytes to the staging source and its reviewed lowering receipt."""
    report = _receipt(root, raw, revision)
    if receipts.digest_bytes(lowered) != report["lowered_c_sha256"]:
        raise ValueError("indexed staging C differs from the lowering receipt")
    return lowered.decode("utf-8")


def observe(root: Path, directory: Path, raw: bytes, lowered: bytes, *, revision: str) -> dict[str, str]:
    """Compile each control separately. A failed build never counts as detection."""
    code = checked_lowering(root, raw, lowered, revision=revision)
    source, exe = directory / "client.c", directory / "client"
    results = {}
    for name in ("plain", "trace", *_CONTROLS):
        program = code if name == "plain" else _instrument(code, name)
        source.write_text(program + "\n" + _DRIVER, encoding="utf-8")
        subprocess.run(["cc", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes",
                        str(source), "-o", str(exe)], check=True, cwd=directory, timeout=60)
        output = subprocess.run([str(exe)], capture_output=True, check=True, cwd=directory, timeout=60).stdout
        results[name] = receipts.digest_bytes(output)
    return results


def verify(root: Path, raw: bytes, observed: object, *, revision: str) -> dict[str, Any]:
    """Reconstruct the complete transcripts, including the expected effect of each compiled defect."""
    report = _receipt(root, raw, revision)
    expected = {name: receipts.digest_bytes(_expected(trace=name != "plain", defect=name))
                for name in ("plain", "trace", *_CONTROLS)}
    if observed != expected or any(expected[name] == expected["trace"] for name in _CONTROLS):
        raise ValueError("indexed staging observations or mutation controls differ")
    return {"source_sha256": report["source_sha256"], "lowered_c_sha256": report["lowered_c_sha256"],
            "cases": len(_expected(trace=False).splitlines()), "killed": list(_CONTROLS), "production_admission": False}
