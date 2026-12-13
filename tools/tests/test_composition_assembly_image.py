# SPDX-License-Identifier: Apache-2.0
"""Placed assembly images join both policy consumers and the physical layout reader."""

import json
import struct
from collections.abc import Generator
from contextlib import contextmanager, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.test_composition import IMAGES, _refused, _write
from tests.test_composition_assembly import _assembly, _product
from tests.test_composition_build_cli import ARTIFACTS, GRAPH, PROJECT, RECORD
from tests.test_composition_layout import BASE, GAP, HTIF, STRIDE
from vos import composition as c
from vos import image
from vos.cli import composer as cli

INDEPENDENT_CASES = True
ELF = "out/roster.elf"
ADDRESS = BASE + 0x2000


def _run(root: Path, command: str = "compose-assembly", path: str = ELF) -> tuple[int, str]:
    args = [command, c.EXAMPLE, "--projections", PROJECT, "--graph", GRAPH, "--image", path]
    if command == "check-build-record":
        args.extend(("--record", RECORD, "--installed-assembly"))
    else:
        args.extend(("--artifacts", ARTIFACTS))
        if command == "build-record":
            args.extend(("--output", RECORD))
    output = StringIO()
    with patch.object(cli.corpus, "find_root", return_value=root), redirect_stdout(output):
        code = cli.main(args)
    return code, output.getvalue()


@contextmanager
def _fixture(address: int = ADDRESS) -> Generator[Path]:
    with _assembly() as (root, _sections):
        raw = c.load(root)
        raw["manifest_base"] = hex(address)
        for name in ("kernel", "supervisor"):
            path = _product(root, name)
            path.write_bytes(path.read_bytes() + b".data\n.dword supervisor_manifest\n")
        _write(root, raw)
        c.emit(root, c.EXAMPLE, PROJECT)
        (root / ELF).write_bytes(b"previous image")
        yield root


def _roundtrip() -> None:
    for address in (ADDRESS, ADDRESS + 512):
        with _fixture(address) as root:
            code, output = _run(root)
            ensure(code == 0, output)
            blob = (root / ELF).read_bytes()
            result = json.loads(output)
            ensure(result["image_sha256"] == c.digest(blob) and result["production_admission"] is False
                   and result["final_target_acceptance"] is False, "only the candidate was published")
            loads = image.read_fixed_loads(blob, allow_empty_loads=True)
            by_base = {segment.address: segment for segment in loads.segments}
            ensure(loads.entry == BASE and by_base[HTIF].data == bytes(8), "boot address and HTIF")
            for index, name in enumerate(IMAGES):
                expected = ((index + 1) << 20 | 0x93).to_bytes(4, "little")
                ensure(by_base[BASE + index * STRIDE].data == expected, f"{name} independent ADDI")
            ensure(by_base[BASE + STRIDE + GAP].data == struct.pack("<QQQ", BASE + 2 * STRIDE, HTIF, address)
                   and by_base[BASE + 2 * STRIDE + GAP].data == struct.pack("<Q", address),
                   "kernel entry import, tohost and both manifest addresses")
            policy = by_base[address]
            words = struct.unpack("<128I", policy.data)
            ensure(policy.flags == image.PF_R and words[:4] == (3, 0, 1, 2)
                   and words[17:20] == (0, 1, 0) and words[77:80] == (5, 3, 7)
                   and not any(words[80:]), "read-only three-service policy and cleared padding")
            ensure(image.read_only_section(blob, ".handler_graph").data == (root / GRAPH).read_bytes(),
                   "exact graph attachment")
            for command in ("build-record", "check-build-record"):
                code, output = _run(root, command)
                ensure(code == 0, output)
            report = json.loads(output)
            ensure(report["image"] == c.reference(root, ELF), "saved record binds this candidate")
            for product in report["assembly"]:
                imports = product["resolved_imports"]
                expected_base = address if product["member"] in ("kernel", "supervisor") else None
                ensure(imports.get("supervisor_manifest") == expected_base, "manifest consumers only")


def _refuse_image(root: Path, phrase: str, path: str = ELF) -> None:
    before = (root / path).read_bytes()
    code, output = _run(root, path=path)
    ensure(code == 1 and phrase in output, output)
    ensure((root / path).read_bytes() == before, "refusal preserved previous bytes")
    ensure(not list((root / "out").glob(".roster.elf.*")), "staging file cleaned up")


def _placement() -> None:
    with _assembly() as (root, _sections):
        (root / ELF).write_bytes(b"original")
        _refuse_image(root, "unresolved manifest")
        raw = c.load(root)
        for address, phrase in ((BASE, "overlaps"), (HTIF, "overlaps"), (ADDRESS + 8, "misplaced"),
                                (0, "misplaced"), (int(raw["graph_placement"]["base"], 16), "overlaps")):
            raw["manifest_base"] = hex(address)
            _write(root, raw)
            _refused(lambda: c.load(root), phrase)
        raw["manifest_base"] = hex(ADDRESS)
        kernel = next(m for m in raw["members"] if m["id"] == "kernel")
        kernel["imports"]["supervisor_manifest"] = "storage"
        _write(root, raw)
        _refused(lambda: c.load(root), "invalid image import")


def _substitution() -> None:
    with _fixture() as root:
        code, output = _run(root)
        ensure(code == 0, output)
        blob = (root / ELF).read_bytes()
        policy = image.read_only_section(blob, ".supervisor_manifest").data
        start = blob.index(policy)
        for offset in (0, 18 * 4, 79 * 4, 511):
            changed = bytearray(blob)
            changed[start + offset] ^= 1
            (root / ELF).write_bytes(changed)
            code, output = _run(root, "build-record")
            ensure(code == 1 and "policy or padding differs" in output, output)
        (root / ELF).write_bytes(blob)
        raw = c.load(root)
        raw["supervisor"]["policy"]["min_dwell"] += 1
        _write(root, raw)
        _refuse_image(root, "stale projection")
        c.emit(root, c.EXAMPLE, PROJECT)
        code, output = _run(root, "build-record")
        ensure(code == 1 and "policy or padding differs" in output, output)
        ensure(not (root / RECORD).exists(), "cannot bind new policy to old loaded bytes")


def _products() -> None:
    with _fixture() as root:
        _refuse_image(root, "overwrite an input", f"{PROJECT}/manifest.c")
        alias = root / "out" / "alias"
        alias.hardlink_to(_product(root, "storage"))
        _refuse_image(root, "overwrite an input", "out/alias")
        product = _product(root, "storage")
        product.write_bytes(product.read_bytes() + b".data\n.dword supervisor_manifest\n")
        _refuse_image(root, "installed assembly: storage")
        product.write_bytes(b".text\n_start:\n.space 132\n")
        _refuse_image(root, "exceeds its reservation")
        product.write_bytes(b".text\n_start:\n")
        _refuse_image(root, "missing required load")


def _publication() -> None:
    write = Path.write_bytes
    for relative, phrase in ((None, "stale source binding"), (ARTIFACTS, "stale build record input"),
                             (GRAPH, "stale build record input"), ("products/kernel.bin", "stale source binding")):
        with _fixture() as root:
            def change(path: Path, data: bytes, target: str | None = relative) -> int:
                if path.name.startswith(".roster.elf."):
                    if target is None:
                        return write(path, data[:-1])
                    source = root / target
                    write(source, source.read_bytes() + b" ")
                return write(path, data)

            with patch.object(Path, "write_bytes", change):
                _refuse_image(root, phrase)


def cases() -> list[Case]:
    return [Case("two-placed-assembly-rosters-and-consumer-imports", _roundtrip),
            Case("unresolved-overlapping-or-shadowed-manifest", _placement),
            Case("policy-padding-and-projection-substitution", _substitution),
            Case("output-alias-and-unusable-assembly-products", _products),
            Case("refuse-short-writes-and-late-input-drift", _publication)]
