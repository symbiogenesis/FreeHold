# SPDX-License-Identifier: Apache-2.0
"""Controls for the [installed load campaign](../vos/roster_loads.py#run)."""

import tempfile
from collections.abc import Callable
from dataclasses import asdict, replace
from functools import partial
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import authenticated_kernel_boot as handoff
from vos import boot, composition_copy, image, receipts, roster_loads, roster_rebuild


def _images() -> None:
    root = TOOLS.parent
    replay = roster_rebuild._replay(root, {})
    paths = replay.bootstrap(root)["paths"]
    inspected = paths["trace"]
    code = bytes.fromhex(inspected["text_hex"])
    cuts = roster_loads._cuts(replay.layout, code)
    evidence, _ = composition_copy._retained_report(
        root, {}, "docs/implementation/retained-evidence/m71a-installed-loads-20261231/report.json",
        "92af3ed4f13db1ae19a3869a3e200a1b91de447d44539b40c9a63e61e39a9344")
    checked = evidence["load_refusals"]
    ensure(evidence["boot"] == replay.report["expected"] and evidence["htif_exit"] == 0
           and checked["successful_comparison"] == replay.report["observations"]["comparison"]
           and checked["comparison_sha256"] == inspected["text_sha256"]
           and checked["signature_wrapper_sha256"] == paths["verification"]["image_sha256"]
           and checked["target_signature_executed"] is False, "load controls require the original boot")
    ensure({cut.width for cut in cuts} == {1, 8}, "missing byte or word comparison")
    ensure(cuts[-1].compared_bytes == inspected["compared_bytes"]
           and cuts[-1].read_pairs == inspected["read_pairs"], "incomplete load coverage")
    for section, cut, recorded in zip(replay.layout.sections, cuts, checked["cases"], strict=True):
        changed = roster_loads.variant(replay, code, cut)
        ensure(recorded["htif_exit"] == 93 and recorded["image_sha256"] == receipts.digest_bytes(changed)
               and asdict(cut).items() <= recorded.items(), "wrong refusal site or physical image")
        loads = image.read_fixed_loads(changed)
        installed = next(s for s in loads.segments if s.address == section.addr)
        ensure(cut.section == section.name and cut.changed_address == section.addr + len(section.data) - 1
               and installed.data[:-1] == section.data[:-1]
               and installed.data[-1] ^ section.data[-1] == 128
               and int.from_bytes(installed.data[-cut.width:], "little") == cut.installed,
               "change at wrong physical address")
    for other in (replay.traced, handoff._flip_load(replay.traced, handoff.SNAPSHOT),
                  handoff._flip_load(replay.traced, cuts[1].base)):
        with patch.object(handoff, "_flip_load", return_value=other):
            _refuse(partial(roster_loads.variant, replay, code, cuts[0]), "image change")

    def drift(command: list[str], console: Path, entries: dict[int, str], tohost: int, _timeout: float, *,
              cwd: Path, strict_trace: bool, image_word: Callable[[int], int | None],
              line_observer: Callable[[str], None]) -> boot.Observation:
        ensure(strict_trace and "--trace-commit" in command and entries == {handoff.ENTRY: "compare"}
               and tohost == replay.layout.tohost and callable(line_observer)
               and image_word(handoff.ENTRY) is not None and image_word(replay.layout.entry) is None,
               "run must check every issued instruction against the comparator alone")
        staged = Path(command[-1])
        ensure(staged.parent == console.parent == cwd and staged.read_bytes() == handoff._flip_load(
            replay.traced, cuts[0].base), "unexpected staged image")
        staged.write_bytes(replay.traced)
        return boot.Observation(boot.Projection([], 0, 0, "", None, None, b"", [], None), b"", 1, False, 0)

    with tempfile.TemporaryDirectory() as temporary, patch.object(boot, "boot_image", side_effect=drift):
        lane = Path(temporary)
        _refuse(partial(roster_loads.run, root, lane, lane / "simulator", b"{}", replay), "inputs changed")


def _refusal() -> None:
    """Exercise the trace reader with a one-word mismatch and a short refusal sequence."""
    base, host = 0x80000000, 0x80001000
    payload = image.elf_bytes([
        image.FixedSection(".text", base, bytes(8), executable=True),
        image.FixedSection(".data", host, bytes(8), writable=True),
        image.FixedSection(".manifest", host + 512, bytes(512)),
    ], {"tohost": (".data", host)}, base)
    offset = handoff._decode(payload).offsets[0]
    reference = handoff.SNAPSHOT + offset
    cut = roster_loads.Cut(".text", base, base + 7, reference, 8, 0, 1 << 63, 0x30, 0x40, 0x4c, 8, 1)
    events = ["ENTER compare", "HTIF 0 8 00000000000000BB", "EXIT 93"]
    projection = boot.Projection(events, 0, 0, "", "FAILURE: 93", 93, b"", [], None)
    result = boot.Observation(projection, b"", 1, False, 0)
    lines = [f"I 0 {handoff.ENTRY:016X} 00000001", "I 1 0000000000000028 00000001",
             f"R {base:X} 8 0 8000000000000000", "X 9 0 8000000000000000",
             "I 2 000000000000002C 00000001", f"R {reference:X} 8 0 0", "X 10 0 0000000000000000",
             "I 3 0000000000000030 00000001", "I 4 0000000000000040 00000001", "X 8 0 00000000000000BB",
             "I 5 0000000000000044 00000001", f"X 5 0 {host:016X}",
             "I 6 0000000000000048 00000001", f"X 6 1 {host:016X}",
             "I 7 000000000000004C 00000001", f"W {host:X} 8 0 00000000000000BB"]

    def check(stream: list[str], observed: boot.Observation = result) -> None:
        observer = roster_loads.Observer(payload, cut, host)
        for line in stream:
            observer.feed(line)
        observer.finish(observed)

    check(lines)
    for omitted in range(len(lines)):
        reason = {0: "missing comparison entry", 2: "comparison read", 5: "unexpected effect"}.get(
            omitted, "mismatch branch" if omitted > 1 and lines[omitted].startswith("I ") else "refusal effects")
        _refuse(partial(check, lines[:omitted] + lines[omitted + 1:]), reason)
    for i, replacement, reason in ((2, f"R {base:X} 8 0 0", "comparison read"),
                                   (3, "X 9 0 0000000000000000", "refusal effects"),
                                   (5, f"R {reference:X} 8 0 8000000000000000", "comparison read"),
                                   (8, "I 4 0000000000000034 00000001", "mismatch branch"),
                                   (13, f"X 6 0 {host:016X}", "refusal effects"),
                                   (15, f"W {host:X} 8 0 0", "unexpected effect")):
        _refuse(partial(check, [*lines[:i], replacement, *lines[i + 1:]]), reason)
    for extra, reason in (("T 0 1", "unexpected effect"), (lines[-1], "refusal effects"),
                          (f"I 8 {base:016X} 00000001", "unexpected scalar transfer")):
        _refuse(partial(check, [*lines, extra]), reason)
    for bad in (replace(result, timed_out=True), replace(result, returncode=93),
                replace(result, projection=replace(projection, verdict="FAILURE: 1")),
                replace(result, projection=replace(projection, instruction_findings=["outside comparator"])),
                replace(result, projection=replace(projection, events=["ENTER kernel", *events]))):
        _refuse(partial(check, lines, bad), "unexpected refusal")


def cases() -> list[Case]:
    return [Case("each signed payload load changes once with its reference intact", _images),
            Case("M-mode comparison stops on the observed mismatch before kernel entry", _refusal)]
