# SPDX-License-Identifier: Apache-2.0
"""Offline Q35d source, installed-byte and refusal checks on actual Rocq output."""

import tempfile
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import asm, composition_copy, dialect, holdfast_pin, holdfast_q35, image, q35d, receipts
from vos.corpus import find_root
from vos.encoding_sites import inspect_text

ROOT = find_root()
EVIDENCE = ROOT / holdfast_pin.EVIDENCE_REL
RETURNS = "q35d-stage0-returns-d52b107-20261212/manifest.json"
RETURNS_SHA = "67cfd37b808beae2d3294ba95b692761da9b2d9d4395cbefa905c8e0360d41ef"
ADDI_PC = 0x800018E0
ADDI = ("addi", (14, 0, 8))


def _probe() -> holdfast_q35._Bundle:
    return holdfast_q35._Bundle(EVIDENCE, f"{q35d.ENTRY}/manifest.json", q35d.ENTRY_SHA)


def _refuse(call: Callable[[], object], reason: str) -> None:
    try:
        call()
    except ValueError as error:
        ensure(reason in str(error), f"unexpected refusal: {error}")
        return
    raise AssertionError(f"expected refusal: {reason}")


def retained_reduction() -> None:
    probe = _probe()
    run = holdfast_q35._Bundle(EVIDENCE, RETURNS, RETURNS_SHA)
    report = run.document("report.json")
    ensure(q35d.render(ROOT, probe).encode() == run.member("Stage0.v.txt"), "staged source differs")
    ensure(q35d.observations(run.member("stdout.txt"), probe) == report["cases"],
           "return observations differ")
    seconds, peak = run.member("usage.txt").split()
    ensure(0 < float(seconds) == report["elapsed_seconds"] <= q35d.LIMIT_SECONDS
           and 0 < int(peak) == report["peak_rss_kib"] <= q35d.LIMIT_BYTES // 1024,
           "invalid measured resource bound")
    ensure(not run.member("stderr.txt") and report["exit"] == 0
           and report["entry_manifest_sha256"] == q35d.ENTRY_SHA
           and report["canonical_manifest_sha256"] == q35d.CANONICAL_SHA
           and report["function_contracts_proved"] is report["production_qualification"] is False,
           "replay boundary differs")


def shared_encoding() -> None:
    binding = _probe().document("byte-binding.json")
    kernel = q35d._kernel(ROOT, binding)
    sites = inspect_text(kernel, binding["start"], {
        ADDI_PC: ADDI, ADDI_PC + 4: ("cincoffset", (12, 12, 14)),
    })
    ensure(next(pc for pc, op in sites.items() if op == ADDI) == ADDI_PC, "first addi site moved")

    cleanup = holdfast_q35._Bundle(
        EVIDENCE, "m71a-copy-cleanup-20261213/manifest.json",
        "64980a4d2df1fb4c23862839d22381f99f304f95442db995b6cf135944eb7d3b")
    target = holdfast_q35._Bundle(
        EVIDENCE, "m71d-qualified-copy-20261204/manifest.json",
        "7fe68bf301d3f1040595fe7644253451f7c1a6c0f9926b654ea5f2c3010331d9")
    assembly = target.document("target-record.json")["assembly_observation"]
    report = cleanup.document("report.json")
    lower = report["results"]["lower"]
    blob = cleanup.member("success.elf.gz")
    base = lower["service_base"]
    load, = [s for s in image.read_fixed_loads(blob).segments if s.address == base and s.flags & image.PF_X]
    body = load.data[:report["service_body_bytes"]]
    section = assembly["sections"][".text"]
    # These two sites use the same unchanged rows as the qualified copy body.
    ensure((assembly["dialect_table_sha256"], receipts.digest(ROOT / dialect.TABLE_PATH))
           == composition_copy.COPY_DIALECT_REFRESH
           and receipts.digest_bytes(blob) == lower["image_sha256"]
           and receipts.digest_bytes(load.data) == lower["service_sha256"]
           and len(body) == section["bytes"] == report["service_body_bytes"]
           and receipts.digest_bytes(body) == section["sha256"] == report["service_body_sha256"],
           "copy-service load differs from the retained compiler output or dialect")
    pc = base + 0x9F0
    inspect_text(body, base, {pc: ADDI, pc + 4: ("cincoffset", (11, 11, 14))})


def rehashed_immediate() -> None:
    binding = _probe().document("byte-binding.json")
    site, = [row for row in binding["sites"] if row["address"] == ADDI_PC]
    lines = (ROOT / q35d.KERNEL).read_bytes().splitlines(keepends=True)
    index = site["source_line"] - 1
    ensure(lines[index].strip() == b"addi x14, x0, 8", "unexpected addi source")
    lines[index] = lines[index].replace(b", 8", b", 9")
    source = b"".join(lines)
    blob = image.elf_bytes(*asm.Assembler(source.decode()).assemble())
    text = bytearray.fromhex(binding["hex"])
    offset = ADDI_PC - binding["start"]
    ensure(text[offset:offset + 4] == bytes.fromhex("13 07 80 00"), "unexpected addi bytes")
    text[offset + 2] = 0x90
    site["word"] = int.from_bytes(text[offset:offset + 4], "little")
    binding.update(source_sha256=receipts.digest_bytes(source), image_sha256=receipts.digest_bytes(blob),
                   bytes_sha256=receipts.digest_bytes(bytes(text)), hex=text.hex())
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        path = root / q35d.KERNEL
        path.parent.mkdir()
        path.write_bytes(source)
        changed = q35d._kernel(root, binding)
    base = binding["start"]
    ensure(inspect_text(changed, base, {})[ADDI_PC] == ("addi", (14, 0, 9)), "inactive mutation")
    _refuse(lambda: inspect_text(changed, base, {ADDI_PC: ADDI}), "expected ('addi', (14, 0, 8))")


def encoding_controls() -> None:
    word = bytes.fromhex("13 07 80 00")
    _refuse(lambda: inspect_text(word[:-1], ADDI_PC, {}), "aligned")
    _refuse(lambda: inspect_text(word, 2**64, {}), "wrap")
    _refuse(lambda: inspect_text(word, ADDI_PC + 4, {ADDI_PC: ADDI}), "found None")
    _refuse(lambda: inspect_text(bytes(4), ADDI_PC, {}), "found []")
    with patch.dict(dialect.TABLE, alias=dialect.TABLE["addi"]):
        _refuse(lambda: inspect_text(word, ADDI_PC, {}), "expected one encoding")


def input_controls() -> None:
    probe = _probe()
    binding = probe.document("byte-binding.json")
    _refuse(lambda: q35d._kernel(ROOT, {**binding, "hex": binding["hex"][:-2]}),
            "installed instructions differ")
    _refuse(lambda: q35d._kernel(ROOT, {**binding, "image_sha256": "0" * 64}), "kernel ELF differs")
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        first = probe.document("report.json")["private_term_files"][0]
        (directory / Path(first["path"]).name).write_bytes(b"substituted")
        canonical = holdfast_q35._Bundle(EVIDENCE, f"{q35d.CANONICAL}/manifest.json", q35d.CANONICAL_SHA)
        model = canonical.document("current-input-binding.json")["model_inputs"]
        changed = {**model, "sources_aggregate": "0" * 64}
        for inputs, reason in ((changed, "live model differs from the compiled term"),
                               (model, "private input differs")):
            with patch.object(q35d.emitter, "preflight_checkout", return_value={"model_inputs": inputs}):
                _refuse(lambda: q35d._inputs(ROOT, directory, directory / "work", probe), reason)


def result_controls() -> None:
    probe = _probe()
    run = holdfast_q35._Bundle(EVIDENCE, RETURNS, RETURNS_SHA)
    stdout = run.member("stdout.txt")
    overlap, touching, _ = run.document("report.json")["cases"]
    result = f"Returned {overlap['return_pc']} 0 {overlap['retired']}".encode()
    right = touching["right"]
    boundary = f"{right['offset']}, {right['width']}, true, Returned".encode()
    for before, after, reason in (
        (b"true, false", b"false, false", "entry capability"),
        (b"false, Returned", b"true, Returned", "slot oracle"),
        (result, result.replace(b" 0 ", b" 1 "), "slot oracle"),
        (result, b"Returned 0 0 1", "return PC"),
        (result, result.rsplit(b" ", 1)[0] + b" 999", "instruction budget"),
        (boundary, b"0, 1, true, Returned", "slot geometry"),
        (b"Returned", b"Budget", "did not return"),
        (b"MissingRegister pma_regions", b"MissingRegister PC", "refusal"),
        (b"ReadRefused", b"WriteRefused", "refusal"),
        (b"BadReturn", b"Returned", "refusal"),
    ):
        changed = stdout.replace(before, after, 1)
        ensure(changed != stdout, "inactive mutation")
        _refuse(lambda data=changed: q35d.observations(data, probe), reason)


def cases() -> list[Case]:
    return [
        Case("retained canonical case results match live harness and assembled bytes", retained_reduction),
        Case("kernel and copy service share the addi with distinct capability operands", shared_encoding),
        Case("reassembled and rehashed immediate fails the original site request", rehashed_immediate),
        Case("misplaced, malformed or ambiguous sites refuse", encoding_controls),
        Case("changed byte interval, ELF and private term refuse", input_controls),
        Case("changed geometry, oracle, retirement, return and refusal controls", result_controls),
    ]
