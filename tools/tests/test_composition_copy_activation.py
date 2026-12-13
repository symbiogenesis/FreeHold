# SPDX-License-Identifier: Apache-2.0
"""Focused controls for the retained copy activation observer."""

import gzip
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import (
    composer,
    composition_copy,
    copy_activation,
    copy_envelope,
    copy_target,
    image,
    trace,
)
from vos import composition_copy_activation as activation
from vos.receipts import digest_bytes

_BASE = 0x80000000
_SERVICE = _BASE + 0x400000
_OFFSETS = {name: index * 4 for index, name in enumerate(copy_envelope.PUBLIC_ENTRIES)}
_CALLS = ("vos_copy_init_generation", "vos_copy_submit", "vos_copy_take")


def _fixture() -> tuple[bytes, list[str]]:
    """Shorten the code while keeping the lower replay's packed caller grants."""
    grants = [0x9044000080200000, 0x887C008080281000, 0x907C210080281008, 0x907C418080281010,
              0x907C620080281018, 0x907C828080281020, 0x907CA30080281028,
              *(0xD0DC000080400000 + _OFFSETS[name] for name in _CALLS)]
    caller = bytearray()
    lines: list[str] = []
    order = 0

    def emit(word: int, *effects: str, entry: str | None = None) -> None:
        nonlocal order
        if entry is None:
            pc = _BASE + len(caller)
            caller.extend(word.to_bytes(4, "little"))
        else:
            pc = _SERVICE + _OFFSETS[entry]
        lines.extend([f"I {order} {pc:016X} {word:08X}", *effects])
        order += 1

    emit(0x13, "X 2 1 4860000080280F80", "X 3 0 0000000000000000", "X 4 0 0000000000000000")
    for index, bits in enumerate(grants):
        emit(0x13, f"W {0x80280F80 + 8 * index:016X} 8 1 {bits:016X}")
    arguments = ({10: 0}, {10: 0, 14: 1, 17: 3}, {10: 0, 11: 2, 13: 4, 14: 5})
    results = ([], ["W 0000000080281010 4 0 00000000"],
               ["W 0000000080281008 1 0 7B", "W 0000000080281018 8 0 0000000000000001",
                "W 0000000080281020 4 0 00000007"])
    for index, name in enumerate(_CALLS):
        for reg, slot in {**arguments[index], 30: 7 + index}.items():
            emit(0x13, f"X {reg} 1 {grants[slot]:016X}")
        emit(0x000F00E7, f"X 1 1 {0xD160000080000004 + len(caller):016X}")
        emit(0x8067, "X 10 0 0000000000000001", *results[index], entry=name)
    emit(0x13, "W 0000000080281028 8 0 0000000000000001")
    lines.append("SUCCESS")
    data = bytes(copy_target.RING_BYTES + 4096) + b"\x7b" + bytes(47)
    blob = image.elf_bytes([
        image.FixedSection(".caller", _BASE, bytes(caller), executable=True),
        image.FixedSection(".data", _BASE + 0x200000, data, writable=True),
        image.FixedSection(".service", _SERVICE, b"\x67\x80\0\0" * len(_OFFSETS), executable=True),
    ], {}, _BASE)
    return blob, lines


def _grant_controls() -> None:
    blob, lines = _fixture()
    loads = image.read_fixed_loads(blob)
    report = activation.observe(loads, _OFFSETS, lines)
    ensure([call["entry"] for call in report["calls"]] == list(_CALLS)
           and report["caller_frame"]["tohost"]["address"] == 0x80280FB0
           and report["unbacked_service_bytes"] == 8192 - len(loads.segments[-1].data),
           "all three handoffs include the caller's actual stack authority and uncovered service extent")
    _refused(lambda: activation.observe(loads, _OFFSETS, lines, service_bytes=4096), "frame grant")
    _refused(lambda: activation.observe(loads, _OFFSETS, lines, caller_bytes=2048), "sealed link")
    _refused(lambda: activation.observe(loads, _OFFSETS, lines[:-1]), "incomplete")
    for before, after, reason in (
            ("I 0 ", "I 1 ", "instruction order"),
            ("I 0 ", "I x ", "malformed"),
            ("00000013", "00000017", "retirement"),
            ("X 4 0", "X 4 1", "root clearance"),
            ("0F80 8 1", "0F80 8 0", "frame grant"),
            ("X 30 1 D0DC", "X 30 1 D05C", "sentry"),
            ("X 14 1 887C", "X 14 1 907C", "argument grant"),
            ("X 10 0 0000000000000001", "X 10 0 0000000000000000", "return"),
            ("1008 1 0 7B", "1000 1 0 7B", "result writes"),
            ("1008 1 0 7B", "1008 1 0 00", "result writes"),
            ("1028 8 0", "1028 8 1", "HTIF")):
        changed = "\n".join(lines).replace(before, after, 1).splitlines()
        _refused(lambda changed=changed: activation.observe(loads, _OFFSETS, changed), reason)


def _receipt_controls() -> None:
    blob, lines = _fixture()
    raw = "\n".join(lines).encode()
    code = image.read_fixed_loads(blob).segments[-1].data
    with tempfile.TemporaryDirectory(prefix="vos-activation-") as tmp:
        root = Path(tmp).resolve()
        elf, replay = root / "image.elf", root / "trace.log"
        elf.write_bytes(blob)
        replay.write_bytes(raw)
        path = root / composition_copy.QUALIFIED_ACTIVATION
        path.parent.mkdir(parents=True)
        bound = {"source-record.json": "a" * 64, "package.s": "b" * 64}
        target = composer.canonical_bytes({
            "source_record_sha256": bound["source-record.json"], "assembly_sha256": bound["package.s"],
            "assembly_observation": {"public_entry_offsets": _OFFSETS, "sections": {
                ".text": {"bytes": len(code), "sha256": digest_bytes(code)}, ".data": {"bytes": 0}}}})
        bound["target-record.json"] = digest_bytes(target)
        report = composer.canonical_bytes({
            "inputs_sha256": bound, "results": {"sample": {
                "copy_base": hex(_SERVICE), "code_sha256": digest_bytes(code), "code_bytes": len(code),
                "image_sha256": digest_bytes(blob), "trace_sha256": digest_bytes(raw), "calls": list(_CALLS),
                "trace_digest": trace.commit_digest(lines).short_digest(),
                "retired_service_words": 3, "writes_within_granted_extents": 15, "htif_exit": 0}}})
        files = {path.name: report, "target-record.json": target}
        manifest = composer.canonical_bytes({"files": {
            name: {"path": name, "bytes": len(data), "sha256": digest_bytes(data)} for name, data in files.items()}})
        for name, data in {**files, "manifest.json": manifest}.items():
            path.with_name(name).write_bytes(data)
        with patch.object(composition_copy, "QUALIFIED_ACTIVATION_SHA256", digest_bytes(manifest)):
            observed = activation.inspect(root, elf, replay)
            ensure(observed["service_hex"] == code.hex() and observed["installed_authority"] is None
                   and observed["production_admission"] is False, "retained authority cannot qualify installation")
            _refused(lambda: activation.inspect(root, elf, replay, require_contained_code=True), "extends beyond")
            replay.write_bytes(raw + b"\n")
            _refused(lambda: activation.inspect(root, elf, replay), "retained digest")
            replay.write_bytes(raw)
            elf.write_bytes(blob + b"\0")
            _refused(lambda: activation.inspect(root, elf, replay), "exact retained ELF")


def _private_handoff() -> None:
    bundle = TOOLS.parent / "docs/implementation/retained-evidence/m71a-isolated-copy-20261212"
    report = json.loads((bundle / "report.json").read_bytes())
    lower = report["results"]["lower"]
    blob = gzip.decompress((bundle / "lower.elf.gz").read_bytes())
    raw = gzip.decompress((bundle / "lower.log.gz").read_bytes())
    ensure(digest_bytes(blob) == lower["image_sha256"] and digest_bytes(raw) == lower["replay_sha256"],
           "the ELF and replay must be the actual lower pair")
    loads = image.read_fixed_loads(blob)
    body = loads.segments[-1].data[:report["service_body_bytes"]]
    target, _ = composition_copy._retained_report(
        TOOLS.parent, {}, Path(composition_copy.QUALIFIED_ACTIVATION).with_name("target-record.json").as_posix(),
        composition_copy.QUALIFIED_ACTIVATION_SHA256)
    assembly = target["assembly_observation"]
    ensure(digest_bytes(body) == assembly["sections"][".text"]["sha256"],
           "the guarded service must start with the complete historical product")
    offsets = assembly["public_entry_offsets"]
    generation = report["generation"]
    lines = raw.decode().splitlines()
    observed = activation.observe_isolated(loads, offsets, body, generation, lines, archived=True)
    ensure(composer.canonical_bytes(observed) == composer.canonical_bytes(lower["observed"])
           and observed["installed_authority"] is None and observed["production_admission"] is False,
           "recompute every retained observation while withholding production authority")
    _refused(lambda: activation.observe_isolated(loads, offsets, body, generation, lines), "physical loads")
    _refused(lambda: activation.observe_isolated(loads, offsets, body[:-4], generation, lines, archived=True),
             "physical loads")
    _refused(lambda: copy_activation.controller(loads.entry, offsets, body[:-1], generation), "complete instructions")
    _refused(lambda: copy_activation.controller(loads.entry, {**offsets, _CALLS[0]: len(body)}, body, generation),
             "entries or generation")
    text = "\n".join(lines)
    last = "W 0000000080280FF8 8 0 0000000000000000"
    start, marker, end = text.rpartition(last)
    ensure(bool(marker), "missing final scrub store")
    _refused(lambda: activation.observe_isolated(loads, offsets, body, generation, (start + end).splitlines(),
                                                archived=True),
             "stack scrub")
    for before, after, reason in (
            ("S 29 1 4874000080281000", "S 29 1 4860000080280000", "MTDC binding"),
            ("W 0000000080281030 8 1", "W 0000000080281030 8 0", "private frame grant"),
            ("W 0000000080280000 8 0", "W 0000000080280000 8 1", "stack scrub"),
            ("X 1 1 696C03E080000288", "X 1 1 E96C03E080000288", "local backward link"),
            ("X 31 0 0000000000000000\nI 2205", "X 31 1 4874000080281000\nI 2205", "register transfer"),
            ("R 0000000080281080 1 0 7B", "R 0000000080281030 8 1 107EA300802810A8", "outside"),
            ("W 0000000080281088 1 0 7B", "W 0000000080281090 1 0 7B", "outside"),
            ("W 0000000080281088 1 0 7B", "W 0000000080281088 1 0 7C", "result writes"),
            ("X 31 1 4874000080281000\nI 7934", "X 31 0 4874000080281000\nI 7934", "frame recovery")):
        ensure(before in text, f"missing control site {before}")
        changed = text.replace(before, after, 1).splitlines()
        _refused(lambda changed=changed: activation.observe_isolated(loads, offsets, body, generation, changed,
                                                                    archived=True),
                 reason)


def _terminal_cleanup() -> None:
    bundle = TOOLS.parent / "docs/implementation/retained-evidence/m71a-copy-cleanup-20261213"
    report = json.loads((bundle / "report.json").read_bytes())
    target, _ = composition_copy._retained_report(
        TOOLS.parent, {}, Path(composition_copy.QUALIFIED_ACTIVATION).with_name("target-record.json").as_posix(),
        composition_copy.QUALIFIED_ACTIVATION_SHA256)
    assembly = target["assembly_observation"]
    offsets = assembly["public_entry_offsets"]
    generation = report["generation"]
    clean = image.read_fixed_loads(gzip.decompress((bundle / "success.elf.gz").read_bytes()))
    body = clean.segments[-1].data[:assembly["sections"][".text"]["bytes"]]
    ensure(digest_bytes(body) == assembly["sections"][".text"]["sha256"],
           "cleanup must bind the complete retained service")
    for stem, fault in (("success", None), ("aborted", _CALLS[0])):
        result = report["results"]["lower" if fault is None else "lower-" + fault]
        blob = gzip.decompress((bundle / f"{stem}.elf.gz").read_bytes())
        raw = gzip.decompress((bundle / f"{stem}.log.gz").read_bytes())
        ensure(digest_bytes(blob) == result["image_sha256"] and digest_bytes(raw) == result["replay_sha256"],
               "mismatched cleanup image or trace")
        loads = image.read_fixed_loads(blob)
        lines = raw.decode().splitlines()
        checked = activation.observe_isolated(loads, offsets, body, generation, lines, fault=fault)
        ensure(composer.canonical_bytes(checked) == composer.canonical_bytes(result["observed"])
               and checked["frame_scrub_bytes"] == 128 and checked["production_admission"] is False,
               "reproduce the terminal cleanup at both exits")
        _refused(lambda: activation.observe_isolated(loads, offsets, body, generation, lines, fault=_CALLS[1]),
                 "physical loads")
        text = "\n".join(lines)
        controls = [
            ("S 29 0 0000000000000000", "S 29 1 4874000080281000"),
            ("W 0000000080281078 8 0 0000000000000000", ""),
            ("W 0000000080281030 8 0 0000000000000000", "W 0000000080281030 8 1 0000000000000000"),
            ("X 31 0 0000000000000000", "X 31 1 4874000080281000")]
        if fault:
            controls += [
                ("W 0000000080280FF8 8 1", "W 0000000080280FF8 8 0"),
                ("C 343 00000000000007B8", "C 343 0000000000000041"),
                ("T 0 28", "X 5 1 4874000080281000\nT 0 28"),
                ("S 31 0 0000000000000000", ""),
                ("R 0000000080281050 8 1", "R 0000000080281050 8 0"),
                ("W 0000000080280FF8 8 0 0000000000000000", ""),
                ("W 00000000802810A8 8 0 0000000000000139", "W 00000000802810A8 8 0 0000000000000001")]
        for marker, replacement in controls:
            before, found, after = text.rpartition(marker)
            ensure(bool(found), f"missing cleanup effect {marker}")
            changed = (before + replacement + after).splitlines()
            _refused(lambda: activation.observe_isolated(loads, offsets, body, generation, changed, fault=fault),
                     "terminal cleanup")
        _refused(lambda: activation.observe_isolated(loads, offsets, body, generation, lines[:-1], fault=fault),
                 "terminal status")


def cases() -> list[Case]:
    return [Case("copy-activation-frame-transfers-and-bounds", _grant_controls),
            Case("copy-activation-private-frame-sail-replay-and-refusals", _private_handoff),
            Case("copy-activation-terminal-scrub-sail-replays-and-refusals", _terminal_cleanup),
            Case("copy-activation-retained-image-trace-and-code-coverage", _receipt_controls)]
