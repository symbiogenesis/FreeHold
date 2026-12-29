# SPDX-License-Identifier: Apache-2.0
"""Physical copy product and producer checks in a six-slot composition."""

import json
import shutil
import struct
from contextlib import redirect_stdout
from functools import partial
from io import StringIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.test_composition import IMAGES, ROOT, _sandbox
from tests.test_composition_assembly_image import ELF
from tests.test_composition_build_cli import ARTIFACTS, GRAPH, PROJECT, RECORD
from tests.test_composition_copy import _refused
from tests.test_composition_layout import BASE, GAP, HTIF, STRIDE
from vos import (
    asm,
    composer,
    composition,
    composition_copy_install,
    composition_copy_member,
    composition_copy_probe,
    composition_copy_roster,
    copy_service,
    image,
    package_artifacts,
)
from vos.cli import composer as cli
from vos.receipts import digest_bytes


def _run(root: Path, *args: str, refusal: str | None = None) -> dict[str, Any]:
    stream = StringIO()
    with patch.object(cli.corpus, "find_root", return_value=root), redirect_stdout(stream):
        code = cli.main(list(args))
    output = stream.getvalue()
    if refusal is not None:
        ensure(code == 1 and refusal in output, output)
        return {}
    ensure(code == 0, output)
    return json.loads(output)


def _others(root: Path, source: str, report: dict[str, Any]) -> None:
    """Use real inventories and the scalar graph, with comparison bytes for all other slots."""
    raw = composition.load(root, source)
    raw.update(tohost=hex(HTIF), manifest_base=hex(BASE + 0x2000),
               graph_placement={"base": hex(BASE + 0x3000), "bytes": 4096})
    paths = {report["artifact_slot"]: report["artifact"]["path"]}
    for row in raw["members"]:
        name = row["id"]
        if name in ("copy-service", "composer", "admission"):
            continue
        product = f"products/{name}.s"
        paths[row["artifact_slot"]] = product
        text = ".text\n_start:\nebreak\n"
        if name in IMAGES:
            address = BASE + STRIDE * IMAGES.index(name)
            row.update(entry="_start", placement={"text_base": hex(address), "text_bytes": GAP,
                                                   "data_base": hex(address + GAP), "data_bytes": GAP})
            if name == "kernel":
                row["imports"] = {"copy_init": "copy-service"}
                text += ".data\nactivation:\n.dword copy_init\n"
        (root / product).write_bytes(text.encode())
    (root / source).write_bytes(composer.canonical_bytes(raw))
    (root / ARTIFACTS).write_bytes(composer.canonical_bytes(paths))
    composition.emit(root, source, PROJECT)
    graph = json.loads((root / PROJECT / "graph-input.json").read_bytes())["payload"]["document"]
    (root / GRAPH).write_bytes(composer.graph_bytes(composer.parse_document(graph)))


def _physical(root: Path, placement: str, record: dict[str, Any]) -> bytes:
    directory = f"out/{placement}"
    export = ("export-copy-member", composition.EXAMPLE, "--placement", placement, "--output", directory)
    report = _run(root, *export)
    source = report["source"]
    relative = report["artifact"]["path"]
    if not isinstance(relative, str):
        raise TypeError("copy member artifact requires a path")
    artifact = root / relative
    original = artifact.read_bytes()
    _others(root, source, report)
    options = (source, "--projections", PROJECT, "--graph", GRAPH, "--image", ELF)
    compose = ("compose-assembly", *options, "--artifacts", ARTIFACTS)
    build = ("build-record", *options, "--artifacts", ARTIFACTS, "--output", RECORD)
    check = ("check-build-record", *options, "--record", RECORD, "--installed-copy")
    _run(root, *compose)
    _run(root, *build)
    result = _run(root, *check)
    observed = result["copy"]
    ensure(result["production_admission"] is False and result["final_target_acceptance"] is False
           and observed["installed_authority"] is None and not observed["authenticated_handoff"],
           "a real service does not promote the comparison products")
    selected = record["layouts"][placement]
    entry = observed["entry"]
    prefix = observed["entry_bytes"]
    ensure(entry + prefix == selected["service_base"]
           and observed["public_abi_addresses"] == selected["public_abi_addresses"]
           and observed["code"] == selected["loads"][-1] and observed["handoff"] == record["handoff"]
           and observed["service_stack_bytes"] == record["stack"]["entry_bytes"],
           "retained protected placement, every public address and bound")
    blob = (root / ELF).read_bytes()
    loads = {s.address: s for s in image.read_fixed_loads(blob).segments}
    text = loads[entry].data
    ensure(loads[entry].flags == image.PF_R | image.PF_X and text[prefix:] == bytes.fromhex(record["code"]["hex"])
           and loads[BASE + STRIDE + GAP].data == struct.pack("<Q", entry),
           "unchanged qualified body, breakpoint guard and kernel import")
    # Independent encoding of the no-link J-type displacement from the real text base.
    offset = selected["entry"] - entry
    jump = 0x6f | ((offset & 0x7fe) << 20) | ((offset & 0x800) << 9) | (offset & 0xff000)
    ensure(text[:prefix] == struct.pack("<I", jump) + bytes.fromhex("73001000") * (prefix // 4 - 1),
           "jump directly to generation initialization and cover every prefix byte")
    assembler = asm.Assembler(original.decode(), "copy-service", text_base=entry)
    assembler.assemble(record_sites=True)
    ensure(4 * len(assembler.sites) == len(text), "the assembler inventories all installed words")
    ensure(observed["required_start_sentry"]["base"] == entry
           and observed["required_start_sentry"]["bytes"] == len(text), "no executable slack")
    probe = observed["entry_probe"]
    ensure(probe["observed_sentry"] == observed["required_start_sentry"] and probe["fresh_execution"] is False
           and probe["fixture_image_sha256"] != digest_bytes(blob), "installed member matches the live fixture")
    if placement == "upper":
        return original

    evidence = (root / composition_copy_roster._REPORT).parent
    trace = evidence / "lower.log.gz"
    saved_trace = trace.read_bytes()
    trace.write_bytes((evidence / "upper.log.gz").read_bytes())
    _run(root, *check, refusal="differs from its retained digest")
    trace.write_bytes(saved_trace)

    # Rebuild every outer binding so each refusal depends on the product itself.
    for before, after in ((b"j vos_copy_init_generation", b"j vos_copy_submit"),
                          (b"ebreak", b"addi x0, x0, 0"), (b".text", b".data\n.dword 3\n.text")):
        artifact.write_bytes(original.replace(before, after, 1))
        _run(root, *compose)
        _run(root, *build)
        _run(root, *check, refusal="artifact differs")
    artifact.write_bytes(original)
    # Change a public symbol without altering the installed code or the assembly source.
    sections, _, symbols = package_artifacts._elf_symbols(blob)
    symtab, = (s for s in sections if s[1] == image.SHT_SYMTAB)
    changed = bytearray(blob)
    value = selected["public_abi_addresses"]["vos_copy_poll"]
    for pos in range(symtab[4], symtab[4] + symtab[5], image.SYM_SIZE):
        if struct.unpack_from("<Q", blob, pos + 8)[0] == value:
            struct.pack_into("<Q", changed, pos + 8, value + 4)
            break
    (root / ELF).write_bytes(changed)
    _run(root, *build)
    _run(root, *check, refusal="wrong symbol address")
    changed = bytearray(blob)
    index = next(i for i, symbol in enumerate(symbols) if symbol[0] == b"kernel.activation")
    struct.pack_into("<Q", changed, symtab[4] + image.SYM_SIZE * index + 8, entry + prefix)
    (root / ELF).write_bytes(changed)
    _run(root, *build)
    _run(root, *check, refusal="undeclared copy-service symbol")
    (root / ELF).write_bytes(blob)
    raw = composition.load(root, source)
    raw["producers"][-1]["sources"].pop()
    (root / source).write_bytes(composer.canonical_bytes(raw))
    composition.emit(root, source, PROJECT)
    _run(root, *build)
    _run(root, *check, refusal="producer differs")
    ensure(artifact.read_bytes() == original and (root / ELF).read_bytes() == blob, "read-only refusal")
    return original


def _joined() -> None:
    # Replay the protected campaign once and freeze its inputs for both placements and mutations.
    inputs: dict[Path, bytes] = {}
    record = composition_copy_install._candidate(ROOT, inputs, {}, switched=True)
    config = copy_service.configuration(ROOT)
    for name in ("lower", "upper"):
        member = composition_copy_member._assemble(record, {}, name)
        case = composition_copy_probe._case(member, config, guard=False)
        guard = composition_copy_probe._case(member, config, guard=True)
        service = case.loads.segments[-1]
        altered = guard.loads.segments[-1]
        ensure(case.loads.segments[:-1] == guard.loads.segments[:-1] and service.data == member.text
               and altered.data[4:] == service.data[4:] and altered.data[:4] == bytes.fromhex("6f004000")
               and case.offsets["vos_copy_init_generation"] == 0,
               "guard reaches the first breakpoint with a single changed instruction")
    with _sandbox() as (root, raw):
        evidence = Path(composition_copy_roster._REPORT).parent
        shutil.copytree(ROOT / evidence, root / evidence, dirs_exist_ok=True)
        snapshots = {root / path.relative_to(ROOT): data for path, data in inputs.items()}
        for path, data in snapshots.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        def reuse(here: Path, bound: dict[Path, bytes], traces: dict[str, bytes], *, switched: bool) -> dict[str, Any]:
            ensure(here == root and switched, "copy member uses the protected campaign")
            bound.update(snapshots)
            return record

        (root / "products").mkdir()
        with patch.object(composition_copy_install, "_candidate", reuse):
            lower = _physical(root, "lower", record)
            upper = _physical(root, "upper", record)
            ensure(lower == upper, "one complete assembly artifact across both protected placements")
            storage = next(row for row in raw["members"] if row["id"] == "storage")
            storage["imports"] = {"call_copy": "copy-service"}
            (root / composition.EXAMPLE).write_bytes(composer.canonical_bytes(raw))
            _run(root, "export-copy-member", composition.EXAMPLE, "--placement", "lower",
                 "--output", "out/refused", refusal="only the kernel")
            ensure(not (root / "out/refused").exists(), "forbidden imports publish no product")


def _jump() -> None:
    jump = composition_copy_probe._jump
    records = ["I 1000 0400006F", "I 1040 00100093"]
    jump(records, 0x1000, 64, 0x1040, None)
    for changed in ([records[1]], records[:1], [records[0], "I 1044 00100093"],
                    ["I 1000 040000EF", records[1]], [records[0], "X 1 0 0000000000000000", records[1]]):
        _refused(partial(jump, changed, 0x1000, 64, 0x1040, None), "without a link")
    _refused(partial(jump, records * 2, 0x1000, 64, 0x1040, None), "reentry")
    guard = ["I 1000 0040006F", "I 1004 00100073", "T 0 3", "I 2000 00100093"]
    jump(guard, 0x1000, 64, 0x1004, 0x2000)
    for changed in (guard[:-1], [*guard[:2], "T 0 28", guard[-1]], [*guard[:3], "I 2004 00100093"]):
        _refused(partial(jump, changed, 0x1000, 64, 0x1004, 0x2000), "trap handler")


def cases() -> list[Case]:
    return [Case("protected-service-in-both-placed-assembly-rosters", _joined),
            Case("protected-roster-entry-jump-and-guard", _jump)]
