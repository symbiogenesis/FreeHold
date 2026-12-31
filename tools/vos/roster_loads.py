# SPDX-License-Identifier: Apache-2.0
"""Exercise [M-mode refusal of changed physical loads](../composer/README.md#refusal-of-changed-physical-loads)."""

import tempfile
from dataclasses import asdict, dataclass, replace
from typing import TYPE_CHECKING, Any

from vos import authenticated_kernel_boot as handoff
from vos import boot, encoding_sites, image, receipts, trace

if TYPE_CHECKING:
    from pathlib import Path

    from vos import roster_rebuild


@dataclass(frozen=True)
class Cut:
    section: str
    base: int
    changed_address: int
    reference_address: int
    width: int
    reference: int
    installed: int
    branch: int
    refusal: int
    store: int
    compared_bytes: int
    read_pairs: int


def variant(replay: roster_rebuild.Replay, code: bytes, cut: Cut) -> bytes:
    """Require the changed physical image to reproduce exactly from the intended section change."""
    blob = handoff._flip_load(replay.traced, cut.base)
    layout = replay.layout
    sections = [replace(s, data=s.data[:-1] + bytes([s.data[-1] ^ 0x80])) if s.name == cut.section else s
                for s in layout.sections]
    sections += [image.FixedSection(".boot", handoff.ENTRY, code, executable=True),
                 image.FixedSection(".boot_snapshot", handoff.SNAPSHOT, replay.payload)]
    if blob == replay.traced or blob != image.elf_bytes(sections, layout.symbols, handoff.ENTRY):
        raise ValueError("unexpected installed image change")
    return blob


def _cuts(layout: handoff._Payload, code: bytes) -> list[Cut]:
    """Match each load to its final word or byte loop in the inspected comparison."""
    sites = encoding_sites.inspect_text(code, handoff.ENTRY, {})
    branches = [(pc, args[2]) for pc, (op, args) in sites.items() if op == "bne" and args[:2] == (9, 10)]
    stores = [pc for pc, op in sites.items() if op == ("sd", (8, 0, 6))]
    if len(stores) != 1 or len({target for _, target in branches}) != 1:
        raise ValueError("expected one common mismatch path")
    result = []
    total = pairs = index = 0
    for section, offset in zip(layout.sections, layout.offsets, strict=True):
        size = len(section.data)
        words = size // 8 if section.addr % 8 == 0 else 0
        tail = size - 8 * words
        total += size
        pairs += words + tail
        index += int(bool(words)) + int(bool(tail))
        if not size or index > len(branches):
            raise ValueError("missing installed load comparison")
        branch, target = branches[index - 1]
        width = 1 if tail else 8
        value = int.from_bytes(section.data[-width:], "little")
        result.append(Cut(section.name, section.addr, section.addr + size - 1,
                          handoff.SNAPSHOT + offset + size - width, width, value, value ^ (1 << (8 * width - 1)),
                          branch, target, stores[0], total, pairs))
    if index != len(branches):
        raise ValueError("extra installed load comparison")
    return result


class Observer:
    """Require the final reads, their register results and the taken branch before the HTIF store."""

    def __init__(self, payload: bytes, cut: Cut, tohost: int) -> None:
        self.comparison = handoff.ComparisonObserver(payload, corrupt=cut.base)
        self.cut = cut
        self.tohost = tohost
        self.reads = 0
        self.pc = -1
        self.path: list[int] = []
        self.effects: list[tuple[int, str, tuple[int, ...]]] = []

    def feed(self, line: str) -> None:
        self.comparison.feed(line)
        if line.startswith("I "):
            pc = int(line.split(" ", 3)[2], 16)
            if self.pc == -1 and pc != handoff.ENTRY:
                raise ValueError("missing comparison entry")
            self.pc = pc
            if self.reads >= 2 * self.cut.read_pairs - 1:
                self.path.append(self.pc)
            return
        if line.startswith("R "):
            self.reads += 1
        if self.reads < 2 * self.cut.read_pairs - 1:
            return
        event = trace.parse_commit_line(line)
        if event is not None:
            kind, _, fields, _ = event
            self.effects.append((self.pc, kind, fields))

    def finish(self, result: boot.Observation) -> None:
        cut = self.cut
        if self.comparison.finish() != {"compared_bytes": cut.compared_bytes, "read_pairs": cut.read_pairs}:
            raise ValueError("unexpected comparison prefix")
        if self.path != [cut.branch - 4, cut.branch, *range(cut.refusal, cut.store + 4, 4)]:
            raise ValueError("missing mismatch branch or refusal path")
        before = [
            (cut.branch - 8, "R", (cut.changed_address + 1 - cut.width, cut.width, 0, cut.installed)),
            (cut.branch - 8, "X", (9, 0, cut.installed)),
            (cut.branch - 4, "R", (cut.reference_address, cut.width, 0, cut.reference)),
            (cut.branch - 4, "X", (10, 0, cut.reference)),
            (cut.refusal, "X", (8, 0, 187)),
        ]
        setup = self.effects[5:-1]
        if (self.effects[:5] != before or self.effects[-1:] != [(cut.store, "W", (self.tohost, 8, 0, 187))]
                or [pc for pc, _, _ in setup] != list(range(cut.refusal + 4, cut.store, 4))
                or len(setup) < 2
                or any(kind != "X" or fields[:2] != (5, 0) for _, kind, fields in setup[:-1])
                or setup[-2][2][2] != self.tohost or setup[-1][1] != "X" or setup[-1][2][:2] != (6, 1)
                or setup[-1][2][2] % (1 << 36) != self.tohost):
            raise ValueError("wrong mismatch values or refusal effects")
        projection = result.projection
        if (result.returncode != 1 or result.timed_out or result.console or projection.console
                or projection.trace_finding is not None or projection.instruction_findings
                or projection.htif_exit != 93 or boot.verdict_code(projection.verdict) != 93
                or projection.events != ["ENTER compare", "HTIF 0 8 00000000000000BB", "EXIT 93"]):
            raise ValueError(f"unexpected refusal for {cut.section}: {projection.events}, {projection.verdict}")


def run(root: Path, lane: Path, simulator: Path, profile: bytes, replay: roster_rebuild.Replay) -> dict[str, Any]:
    """Use the grant replay's exact build, successful control, input snapshot and final drift checks."""
    paths = replay.bootstrap(root)["paths"]
    code = bytes.fromhex(paths["trace"]["text_hex"])
    executable = image.ExecutableImage(((handoff.ENTRY, code),))
    cases = []
    with tempfile.TemporaryDirectory(prefix="roster-loads-", dir=lane) as temporary:
        work = Path(temporary)
        configuration, elf, console = work / "profile.json", work / "roster.elf", work / "console.log"
        configuration.write_bytes(profile)
        command = [str(simulator), "--config", str(configuration), "--trace-commit",
                   "--terminal-log", str(console), "--inst-limit", "4000000", str(elf)]
        for cut in _cuts(replay.layout, code):
            blob = variant(replay, code, cut)
            elf.write_bytes(blob)
            if configuration.read_bytes() != profile or elf.read_bytes() != blob:
                raise ValueError("staged refusal inputs differ")
            observer = Observer(replay.payload, cut, replay.layout.tohost)
            result = boot.boot_image(command, console, {handoff.ENTRY: "compare"}, replay.layout.tohost,
                                     300, cwd=work, image_word=executable.word, strict_trace=True,
                                     line_observer=observer.feed)
            if configuration.read_bytes() != profile or elf.read_bytes() != blob:
                raise ValueError("staged refusal inputs changed")
            observer.finish(result)
            cases.append(asdict(cut) | boot.expected_block(result, receipts.digest_bytes(blob))
                         | {"htif_exit": result.projection.htif_exit})
    return {"scope": "traced comparison against the trusted development snapshot",
            "comparison_sha256": paths["trace"]["text_sha256"],
            "signature_wrapper_sha256": paths["verification"]["image_sha256"],
            "target_signature_executed": False, "cases": cases}
