# SPDX-License-Identifier: Apache-2.0
"""Load an independently identified scalar image and compare synchronous boot observations.

[Loader contract](../../docs/hardware/fpga-bring-up.md#exercise-the-loader-end-to-end)
"""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Protocol

from vos import boot, image, jsonc, receipts, rtltrace, socmap
from vos.jsonutil import unique_object


class LoaderError(ValueError):
    """A load, reset transition or capture cannot establish the requested run."""


@dataclass(frozen=True)
class Readback:
    """Physical contents after closing the write port, read independently of its requests."""

    attempt: int
    configuration_sha256: str
    reset_held: bool
    writes_enabled: bool
    reset_pc: int
    segments: tuple[image.LoadSegment, ...]
    tagged_granules: tuple[int, ...]


class Port(Protocol):
    """Trusted testbench interface. All operations are conditional on the same reset epoch."""

    def begin(self) -> int:
        """Refuse a running target. Hold reset, discard prior staging and return a fresh epoch."""
        ...

    def write(self, attempt: int, segment: image.LoadSegment) -> int:
        """Write ordinary bytes, clearing overlapping tags. Return the transferred byte count."""
        ...

    def seal(self, attempt: int, entry: int) -> Readback:
        """Close writes, set the reset vector and read the full physical load inventory."""
        ...

    def release(self, attempt: int) -> bool:
        """Atomically release only a still-held and sealed epoch. Keep writes disabled."""
        ...

    def abort(self, attempt: int) -> None:
        """Cancel only this attempt with reset held. A reset invalidates all outstanding work."""
        ...


@dataclass(frozen=True)
class Loaded:
    attempt: int
    configuration_sha256: str
    hart: int
    loads: image.FixedElfLoads
    entries: tuple[tuple[int, str], ...]
    tohost: int
    expected: boot.Expected


def _placement(configuration: bytes, loads: image.FixedElfLoads) -> int:
    try:
        cfg = json.loads(jsonc.strip_comments(configuration.decode()), object_pairs_hook=unique_object)
        memory = cfg["memory"]
        bits = memory["physaddr_bits"]
        hart = cfg["platform"]["hartid"]
        regions = [socmap.Region.from_json(i, row) for i, row in enumerate(memory["regions"])]
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise LoaderError(f"invalid scalar configuration: {error}") from error
    if type(bits) is not int or not 1 <= bits <= 64 or type(hart) is not int or not 0 <= hart < 1 << 64:
        raise LoaderError("invalid physical width or hart")
    for region in regions:
        if region.base < 0 or region.size <= 0 or region.base + region.size > 1 << bits:
            raise LoaderError("invalid physical region")
    for segment in loads.segments:
        end = segment.address + len(segment.data)
        owners = [r for r in regions if r.base < end and segment.address < r.base + r.size]
        if (len(owners) != 1 or owners[0].io or owners[0].base > segment.address
                or end > owners[0].base + owners[0].size):
            raise LoaderError(f"load at {segment.address:#x} requires one main-memory region")
        owner = owners[0]
        if (not owner.readable or (segment.flags & image.PF_X and not owner.executable)
                or (segment.flags & image.PF_W and not owner.writable)):
            raise LoaderError(f"load at {segment.address:#x} violates region permissions")
    return hart


def _executable(loads: image.FixedElfLoads) -> image.ExecutableImage:
    return image.ExecutableImage(tuple((s.address, s.data) for s in loads.segments if s.flags & image.PF_X))


def _verify(observed: Readback, attempt: int, configuration_sha256: str,
            expected: image.FixedElfLoads) -> None:
    if (type(observed.attempt) is not int or observed.attempt != attempt
            or observed.reset_held is not True or observed.writes_enabled is not False):
        raise LoaderError("stale attempt or unsafe reset state")
    if observed.configuration_sha256 != configuration_sha256:
        raise LoaderError("target configuration differs")
    if type(observed.reset_pc) is not int or observed.reset_pc != expected.entry:
        raise LoaderError("staged reset entry differs")
    if observed.tagged_granules != ():
        raise LoaderError("ordinary image load left capability tags")
    if len(observed.segments) != len(expected.segments):
        raise LoaderError("physical load count differs")
    for got, want in zip(observed.segments, expected.segments, strict=True):
        if (type(got.address) is not int or type(got.flags) is not int
                or type(got.data) is not bytes or got != want):
            raise LoaderError(f"physical readback differs at {want.address:#x}")


def _transfer(port: Port, attempt: int, loads: image.FixedElfLoads, configuration_sha256: str) -> None:
    if type(attempt) is not int or attempt < 0:
        raise LoaderError("invalid reset epoch")
    for segment in loads.segments:
        count = port.write(attempt, segment)
        if type(count) is not int or count != len(segment.data):
            raise LoaderError(f"incomplete transfer at {segment.address:#x}")
    _verify(port.seal(attempt, loads.entry), attempt, configuration_sha256, loads)
    if port.release(attempt) is not True:
        raise LoaderError("reset epoch expired before release")


def load(port: Port, recipe: boot.Recipe, elf: bytes, configuration: bytes,
         configuration_sha256: str) -> Loaded:
    """Use a reviewed [boot recipe](boot.py#Recipe) and independently supplied configuration identity."""
    expected = recipe.expected
    if expected is None or type(elf) is not bytes or receipts.digest_bytes(elf) != expected.image_sha256:
        raise LoaderError("missing reference or wrong image")
    if type(configuration) is not bytes or receipts.digest_bytes(configuration) != configuration_sha256:
        raise LoaderError("wrong configuration")
    loads = image.read_fixed_loads(elf, allow_empty_loads=True)
    entries = tuple((m.text_base, m.id) for m in recipe.members)
    if (not entries or loads.entry != entries[0][0] or len(dict(entries)) != len(entries)
            or len({name for _, name in entries}) != len(entries)):
        raise LoaderError("reset must select the first distinct member entry")
    code = _executable(loads)
    if any(code.word(pc) is None for pc, _ in entries):
        raise LoaderError("each entry requires an aligned executable word")
    if dict(entries).keys() != dict(code.regions).keys():
        raise LoaderError("executable load bases differ from member entries")
    htif = image.LoadSegment(recipe.tohost, image.PF_R | image.PF_W, bytes(boot.HTIF_BYTES))
    if recipe.tohost % boot.HTIF_BYTES or htif not in loads.segments:
        raise LoaderError("missing initialized HTIF doubleword")
    data = {m.data_base for m in recipe.members}
    data.add(recipe.tohost)
    graph = {recipe.composer.address} if recipe.composer is not None else set()
    if any(s.address not in data for s in loads.segments if s.flags & image.PF_W):
        raise LoaderError("writable load outside the recipe")
    if {s.address for s in loads.segments if s.flags == image.PF_R} != graph:
        raise LoaderError("read-only load differs from the declared graph")
    hart = _placement(configuration, loads)
    attempt = port.begin()
    try:
        _transfer(port, attempt, loads, configuration_sha256)
    except BaseException:
        port.abort(attempt)
        raise
    return Loaded(attempt, configuration_sha256, hart, loads, entries, recipe.tohost, expected)


def _numbered(frame: rtltrace.FrameV2, tohost: int) -> Iterator[str]:
    """Restore the order fields already validated by the frame decoder."""
    order = 0
    stopped = False
    for record in frame.records:
        if stopped:
            raise LoaderError("capture continues after the HTIF exit")
        if record.startswith("T 1 "):
            raise LoaderError("interrupt comparison requires a qualified trap convention")
        if record.startswith("I "):
            yield f"I {order} {record[2:]}"
            order += 1
        else:
            if record.startswith("W "):
                _, address, width, _, value = record.split()
                word = int(value, 16)
                stopped = (int(address, 16) == tohost and int(width) == boot.HTIF_BYTES
                           and word >> 56 == 0 and bool(word & 1))
            yield record


def compare(run: Loaded, *, attempt: int, frame: bytes, console: bytes, complete: bool) -> boot.Projection:
    """Compare a complete, lossless synchronous capture with both reviewed boot digests."""
    if complete is not True or type(attempt) is not int or attempt != run.attempt:
        raise LoaderError("incomplete or stale boot capture")
    decoded = rtltrace.decode_v2(frame)
    if decoded.hart != run.hart or not decoded.records or not decoded.records[0].startswith(
            f"I {run.loads.entry:016X} "):
        raise LoaderError("capture starts on another hart or reset PC")
    projection = boot.project(_numbered(decoded, run.tohost), dict(run.entries), run.tohost,
                              image_word=_executable(run.loads).word, strict_trace=True)
    if projection.trace_finding is not None:
        raise LoaderError(projection.trace_finding)
    if projection.instruction_findings:
        raise LoaderError(projection.instruction_findings[0])
    if projection.htif_exit != 0:
        raise LoaderError("missing successful HTIF exit")
    if (type(console) is not bytes or console != projection.console
            or receipts.digest_bytes(console) != run.expected.console_sha256):
        raise LoaderError("console differs from HTIF or the reference")
    if len(projection.events) != run.expected.events or projection.event_sha256 != run.expected.event_sha256:
        raise LoaderError("boot events differ from the reference")
    return projection
