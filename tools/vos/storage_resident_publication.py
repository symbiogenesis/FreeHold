# SPDX-License-Identifier: Apache-2.0
"""Replay the [native publisher](../../components/storage/host/typed_device.c) on the modeled disk.

The target replays a bounded transaction stream. A fresh native process reopens
each full readback, and fresh protected clients check the checkpoint transitions.
"""

import struct
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vos import compiler_diff, image, receipts, trace
from vos import storage_resident_join as resident
from vos import storage_resident_pio as pio
from vos.storage_resident_tree import (
    CHECKPOINT_SECTOR,
    CHECKPOINT_SPAN,
    EXTENT_SECTOR,
    FRAME_BYTES,
    REDO_SECTOR,
    ROOT_SECTOR,
    SECTOR,
    VOLUME,
)

_BASE = 0x80600000
_DATA = _BASE + 0x10000
_BACK = _BASE + 0x20000
_REPORT = _BASE + 0x30000
_COUNT = 2 * pio.SECTORS
# Changed blocks for these two-frame, one-leaf transactions.
# Each phase ends with a barrier, including nonce reservation before sealing.
_REPLACE = ((0,), (EXTENT_SECTOR, 20, 21, 22, 23, 1),
            (CHECKPOINT_SECTOR, CHECKPOINT_SECTOR + 1, CHECKPOINT_SECTOR + 2),
            (ROOT_SECTOR, ROOT_SECTOR + 1, ROOT_SECTOR + 2, 1, 6, 7, 8))
_DELETE = ((0,), (20, 21, 22, 23, 1), (2, 3, 4, 5), (17, 18, 19, 1, 6, 7, 8, 9))
type Operation = tuple[int, bytes] | None


@dataclass(frozen=True)
class Cut:
    commands: tuple[Operation, ...]
    medium: bytes
    generations: tuple[int, int]
    reservation: int


def _decode(raw: bytes, slot: int) -> tuple[Operation, ...]:
    """Require the expected writes in each phase and a successful final flush."""
    offset = VOLUME
    commands: list[Operation] = []
    for phase in (*_REPLACE, *_DELETE):
        for index in phase:
            sector = slot * pio.SECTORS + index
            if raw[offset:offset + 2] != bytes((ord("W"), sector)):
                raise ValueError("wrong native publication block or order")
            commands.append((sector, raw[offset + 2:offset + 2 + SECTOR]))
            offset += 2 + SECTOR
        if raw[offset:offset + 1] != b"F":
            raise ValueError("missing native publication barrier")
        commands.append(None)
        offset += 1
    if len(raw) != offset + VOLUME:
        raise ValueError("surplus native publication commands")
    return tuple(commands)


def plan(exports: tuple[bytes, bytes], trees: tuple[bytes, ...]) -> list[Cut]:
    """Interleave the two publications. Read back all blocks after each command pair."""
    if len(trees) != 2:
        raise ValueError("both successor volumes required")
    initial = b"".join(raw[:VOLUME] for raw in exports)
    media = bytearray(initial)
    successors = b"".join(tree[-VOLUME:] for tree in trees)
    deleted = b"".join(raw[-VOLUME:] for raw in exports)
    streams = [_decode(raw, slot) for slot, raw in enumerate(exports)]
    cuts: list[Cut] = []
    cp = CHECKPOINT_SECTOR * SECTOR
    for slot in range(2):
        first = slot * VOLUME + cp
        if (initial[first + 32:first + 40] != (2).to_bytes(8, "little") or
                initial[first:first + CHECKPOINT_SPAN] != initial[first + CHECKPOINT_SPAN:first + 2 * CHECKPOINT_SPAN]):
            raise ValueError("wrong native predecessor")
    replacement = sum(len(phase) + 1 for phase in _REPLACE)
    for index, pair in enumerate(zip(*streams, strict=True)):
        reservation = 3 if index < replacement else 4
        expected = successors if reservation == 3 else deleted
        last_primary = (_REPLACE if reservation == 3 else _DELETE)[2][-1]
        pending: list[Operation] = []
        for slot, op in enumerate(pair):
            pending.append(op)
            if op is not None:
                block, payload = op
                start = block * SECTOR
                if media[start:start + SECTOR] == payload:
                    raise ValueError("unchanged native publication block")
                media[start:start + SECTOR] = payload
            # Also capture the instant when only the first primary has landed.
            if slot == 0 and (op is None or op[0] != last_primary):
                continue
            generations = []
            for i in range(2):
                at = VOLUME * i + cp
                selected = media[at:at + CHECKPOINT_SPAN] == expected[at:at + CHECKPOINT_SPAN]
                generations.append(reservation if selected else reservation - 1)
            cuts.append(Cut(tuple(pending), bytes(media), (generations[0], generations[1]), reservation))
            pending.clear()
        if index == replacement - 1 and media != successors:
            raise ValueError("incomplete native publication transition")
    if (media != deleted or
            {cut.generations for cut in cuts} != {(2, 2), (3, 2), (3, 3), (4, 3), (4, 4)}):
        raise ValueError("incomplete native publication transition")
    return cuts


def _controller(device: int, size: int, cuts: list[Cut]) -> tuple[bytes, bytes]:
    lines = [".text", "_start:", "cmove c4, c1"]
    data = b"".join(op[1] for cut in cuts for op in cut.commands if op is not None)
    for reg, address, length, mask in ((9, device, size, 6), (8, _DATA, len(data), 2),
                                        (14, _BACK, 2 * VOLUME, 6), (15, _REPORT, 8, 6)):
        lines += [f"li x5, {address}", f"csetaddr c{reg}, c4, x5", f"li x5, {length}",
                  f"csetbounds c{reg}, c{reg}, x5", f"li x5, {mask}", f"candperm c{reg}, c{reg}, x5"]
    lines += ["cmove c1, cnull", "cmove c4, cnull"]
    for offset, value in ((0, 1), (8, SECTOR), (16, _COUNT), (24, 0)):
        lines += ["fence iorw, iorw", f"ld x6, {offset}(c9)", "fence iorw, iorw",
                  f"li x5, {value}", "bne x5, x6, refuse"]
    for cut in cuts:
        for op in cut.commands:
            if op is None:
                lines += ["li x5, 3", "cjal c17, issue"]
            else:
                lines += [f"li x11, {op[0]}", "cjal c17, write_block"]
        lines += ["cmove c10, c14", "li x11, 0", f"li x12, {_COUNT}", "cjal c17, read_span"]
    lines += [
        "li x5, 1", "j exit", "refuse:", "li x5, 3", "exit:", "sd x5, 0(c15)", "halt:", "j halt",
        *pio.writer(), *pio.reader(),
    ]
    return resident._assemble("\n".join(lines) + "\n", _BASE).text, data


def _effects(log: Path, text: bytes, device: int, size: int, digest: trace.CommitDigest) -> Iterator[pio.Effect]:
    pc = word = last_pc = last_word = 0
    prior = None
    fence = False
    terminal = False
    with log.open(encoding="utf-8") as lines:
        for line in lines:
            parsed = trace.parse_commit_line(line)
            if parsed is None:
                if line[:2] in ("I ", "T ", "R ", "W ", "X ", "C ", "S "):
                    raise ValueError("malformed publication trace")
                continue
            kind, order, fields, normalized = parsed
            digest.add(normalized)
            if kind == "I":
                last_pc, last_word = pc, word
                pc, word = fields
                if prior is None and pc != _BASE:
                    continue
                if (order is None or (prior is not None and order != prior + 1) or pc % 4 or
                        not _BASE <= pc <= _BASE + len(text) - 4 or struct.unpack_from("<I", text, pc - _BASE)[0] != word):
                    raise ValueError("wrong retired publication instruction")
                prior = order
                if fence and (pc, word) != (last_pc + 4, pio.FENCE):
                    raise ValueError("missing trailing publication fence")
                fence = False
            elif kind == "T":
                raise ValueError("publication trap")
            elif prior is not None and kind in ("R", "W"):
                address, width, tag, value = fields
                if width != 8 or tag or terminal:
                    raise ValueError("unexpected publication width, tag or terminal access")
                if device <= address < device + size:
                    if (pc, last_word) != (last_pc + 4, pio.FENCE):
                        raise ValueError("missing leading publication fence")
                    fence = True
                terminal = address == _REPORT
                yield kind, address, value
    if not terminal or fence:
        raise ValueError("incomplete publication trace")


def verify(events: Iterator[pio.Effect], device: int, cuts: list[Cut], *, repair_buffer: int | None = None) -> list[bytes]:
    """Read the returned medium from retired stores and compare it to the native prefixes."""
    def expect(kind: str, addr: int, value: int) -> None:
        if next(events, None) != (kind, addr, value):
            raise ValueError(f"unexpected publication effect at {addr:#x}")

    if repair_buffer is None:
        for offset, value in ((0, 1), (8, SECTOR), (16, _COUNT), (24, 0)):
            expect("R", device + offset, value)
    back = _BACK if repair_buffer is None else repair_buffer
    data = _DATA
    result = []
    for cut in cuts:
        for op in cut.commands:
            if op is not None:
                block, payload = op
                expect("W", device + 40, block)
                for i, (value,) in enumerate(struct.iter_unpack("<Q", payload)):
                    if repair_buffer is None:
                        expect("R", data, value)
                        data += 8
                    expect("W", device + 256 + 8 * i, value)
            expect("W", device + 48, 3 if op is None else 2)
            pio.completion(events, device)
            expect("W", device + 56, 1)
        medium = bytearray()
        for block in range(_COUNT):
            expect("W", device + 40, block)
            expect("W", device + 48, 1)
            pio.completion(events, device)
            for offset in range(0, SECTOR, 8):
                read = next(events, None)
                store = next(events, None)
                if (read is None or read[:2] != ("R", device + 256 + offset) or
                        store != ("W", back + len(medium), read[2])):
                    raise ValueError("wrong publication readback transfer")
                medium.extend(store[2].to_bytes(8, "little"))
            expect("W", device + 56, 1)
        if medium != cut.medium:
            raise ValueError("publication readback disagrees with native medium")
        result.append(bytes(medium))
    if repair_buffer is None:
        expect("W", _REPORT, 1)
    if next(events, None) is not None:
        raise ValueError("surplus publication effects")
    return result


def recover(binary: Path, medium: bytes, expected: tuple[int, int], reservation: int) -> None:
    result = subprocess.run([binary, "replacement-recover"], cwd=binary.parent, input=medium, capture_output=True,
                            timeout=15, check=False)
    if result.returncode or result.stdout != b"".join(f"{value} {reservation}\n".encode() for value in expected):
        raise ValueError(f"native readback recovery disagrees with the generation transition: {result.stderr!r}")


def _probes(cuts: list[Cut], images: list[bytes]) -> dict[str, tuple[bytes, tuple[int, int]]]:
    """Include both primary transitions before the new home leaves and mirrors are installed."""
    first = next(i for i, cut in enumerate(cuts) if cut.generations == (3, 2))
    published = next(i for i, cut in enumerate(cuts) if cut.reservation == 4) - 1
    deletion = next(i for i, cut in enumerate(cuts) if cut.generations == (4, 3))
    # Exchange the two complete slots while keeping all other bytes fixed.
    reversed_copies = bytearray(images[deletion + 1])
    for base in (0, VOLUME):
        at = base + CHECKPOINT_SECTOR * SECTOR
        mid, end = at + CHECKPOINT_SPAN, at + 2 * CHECKPOINT_SPAN
        reversed_copies[at:end] = reversed_copies[mid:end] + reversed_copies[at:mid]
    probes = {name: (images[i], cuts[i].generations) for name, i in (
        ("partial-primary", first - 1), ("one-primary", first), ("before-home", first + 2),
        ("partial-mirror", published - 2), ("partial-deletion", deletion - 1),
        ("one-deletion", deletion), ("both-deletions", deletion + 1))}
    probes["mirrored-deletions"] = bytes(reversed_copies), cuts[deletion + 1].generations
    probes["deleted"] = images[-1], cuts[-1].generations
    probes["published"] = images[published], cuts[published].generations
    return probes


def _execute(work: Path, simulator: Path, profile: Path, initial: bytes,
             cuts: list[Cut]) -> tuple[dict[str, Any], list[bytes]]:
    device, size, config = pio.device(profile, (initial[:VOLUME], initial[VOLUME:]))
    text, data = _controller(device, size, cuts)
    elf, cfg, log = (work / f"publish.{suffix}" for suffix in ("elf", "json", "log"))
    image.write_elf(elf, [
        image.FixedSection(".text", _BASE, text, executable=True),
        image.FixedSection(".inputs", _DATA, data),
        image.FixedSection(".snapshot", _BACK, bytes(2 * VOLUME), writable=True),
        image.FixedSection(".report", _REPORT, bytes(8), writable=True),
    ], {"tohost": (".report", _REPORT)}, _BASE)
    cfg.write_bytes(config)
    identity = receipts.digest(elf)
    with log.open("wb") as output:
        result = subprocess.run([simulator, "--config", cfg, "--inst-limit", "2000000", "--trace-commit", elf],
                                cwd=work, stdout=output, stderr=subprocess.STDOUT, check=False, timeout=180)
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 1024))
        verdict = compiler_diff.htif_verdict(stream.read().decode(), result.returncode)
    if result.returncode or verdict[:2] != ("pass", 0) or identity != receipts.digest(elf) or cfg.read_bytes() != config:
        raise ValueError(f"bad publication exit or changed image: {verdict}")
    digest = trace.CommitDigest()
    images = verify(_effects(log, text, device, size, digest), device, cuts)
    return {"elf_sha256": identity, "trace_digest": digest.hexdigest(), "htif_exit": 0,
            "profile_sha256": receipts.digest_bytes(config)}, images


def repair_plan(initial: bytes, published: bytes, deleted: bytes, raw: bytes) -> list[Cut]:
    """Check a cold PIO writer against the uninterrupted publication, including partial home blocks."""
    if any(len(medium) != 2 * VOLUME for medium in (initial, published, deleted)):
        raise ValueError("wrong repair volume size")
    offset = 0
    medium = bytearray(initial)
    cuts = []
    for slot in range(2):
        # Home, reusable marker, mirror. Skip exactly the blocks already installed.
        for index in _REPLACE[-1]:
            block = slot * pio.SECTORS + index
            at = block * SECTOR
            wanted = published[at:at + SECTOR]
            if medium[at:at + SECTOR] == wanted:
                continue
            if raw[offset:offset + 2 + SECTOR] != bytes((ord("W"), block)) + wanted:
                raise ValueError("wrong repair write order or bytes")
            offset += 2 + SECTOR
            medium[at:at + SECTOR] = wanted
            cuts.append(Cut(((block, wanted),), bytes(medium), (3, 3), 3))
        if raw[offset:offset + 1] != b"F":
            raise ValueError("missing repair flush")
        offset += 1
        cuts.append(Cut((None,), bytes(medium), (3, 3), 3))
    if medium != published or raw[offset:] != deleted:
        raise ValueError("wrong repaired publication or successor deletion")
    return cuts


def repair(binary: Path, initial: bytes, published: bytes, deleted: bytes) -> list[Cut]:
    """Use a fresh native PIO client with only the durable readback of the two volumes."""
    result = subprocess.run([binary, "replacement-repair"], cwd=binary.parent, input=initial, capture_output=True,
                            timeout=15, check=False)
    if result.returncode:
        raise ValueError(f"native replacement repair failed: {result.stderr!r}")
    return repair_plan(initial, published, deleted, result.stdout)


def home_only(medium: bytes) -> bytes:
    """Remove both mirrors and all redo frames from a test copy after persistence."""
    if len(medium) != 2 * VOLUME:
        raise ValueError("wrong repair volume size")
    source = bytearray(medium)
    for slot in range(2):
        base = slot * VOLUME
        journal = base + SECTOR
        if source[journal + 12:journal + 16] != (1).to_bytes(4, "little"):
            raise ValueError("cannot test the home leaf before journal reuse")
        source[journal + 8:journal + 12] = bytes(4)
        mirror = base + CHECKPOINT_SECTOR * SECTOR + CHECKPOINT_SPAN
        source[mirror:mirror + CHECKPOINT_SPAN] = bytes(CHECKPOINT_SPAN)
        # The predecessor extent immediately follows the two reserved frames.
        start = base + REDO_SECTOR * SECTOR
        length = 2 * (FRAME_BYTES + 32)
        source[start:start + length] = bytes(length)
    return bytes(source)


def target_repair(events: list[pio.Effect], device: int, back: int, native: list[Cut],
                  volumes: tuple[bytes, ...], delivered: tuple[int, ...]) -> tuple[list[dict[str, Any]], bytes | None]:
    """Match the protected writer to each independent native prefix, preserving a refused peer."""
    steps = len(_REPLACE[-1]) + 1
    if (len(native) != 2 * steps or len(volumes) != 2 or any(len(v) != VOLUME for v in volumes) or
            len(delivered) != 2 or any(length not in (0, 39) for length in delivered)):
        raise ValueError("wrong protected repair population")
    expected = []
    medium = bytearray(b"".join(volumes))
    commands: list[int | str] = []
    for index, cut in enumerate(native):
        slot = index // steps
        if not delivered[slot]:
            continue
        start = slot * VOLUME
        medium[start:start + VOLUME] = cut.medium[start:start + VOLUME]
        op, = cut.commands
        commands.append("flush" if op is None else op[0])
        expected.append(Cut(cut.commands, bytes(medium), cut.generations, cut.reservation))
    images = verify(iter(events), device, expected, repair_buffer=back)
    return ([{"command": op, "readback_sha256": receipts.digest_bytes(data)}
             for op, data in zip(commands, images, strict=True)], images[-1] if images else None)


def _repair(work: Path, simulator: Path, profile: Path, binary: Path,
            probes: dict[str, tuple[bytes, tuple[int, int]]]) -> tuple[dict[str, Any], list[Cut]]:
    initial, published, deleted = (probes[name][0] for name in ("before-home", "published", "deleted"))
    cuts = repair(binary, initial, published, deleted)
    if len(cuts) != 2 * (len(_REPLACE[-1]) + 1):
        raise ValueError("expected two interrupted replacements before home installation")
    work.mkdir()
    report, images = _execute(work, simulator, profile, initial, cuts)
    prefixes = []
    for cut, medium in zip(cuts, images, strict=True):
        recover(binary, medium, cut.generations, cut.reservation)
        resumed = repair(binary, medium, published, deleted)
        op, = cut.commands
        prefixes.append({"command": "flush" if op is None else op[0],
                         "readback_sha256": receipts.digest_bytes(medium),
                         "resumed_writes": len(resumed) - 2})
    isolated = home_only(images[-1])
    recover(binary, isolated, (3, 3), 3)
    return {**report, "prefixes": prefixes, "native_pio_writer": True,
            "home_only_sha256": receipts.digest_bytes(isolated),
            "initial_sha256": receipts.digest_bytes(initial), "published_sha256": receipts.digest_bytes(published),
            "reused_deletion_sha256": receipts.digest_bytes(deleted)}, cuts


def run(work: Path, simulator: Path, profile: Path, trees: tuple[bytes, ...],
        producer: str) -> tuple[dict[str, Any], dict[str, tuple[bytes, tuple[int, int]]], list[Cut]]:
    """Reuse one controller execution for all prefixes, reopening each from cold state."""
    exports = ((work / "system.bin").read_bytes(), (work / "user.bin").read_bytes())
    cuts = plan(exports, trees)
    report, images = _execute(work, simulator, profile, b"".join(raw[:VOLUME] for raw in exports), cuts)
    binary = work / "publisher"
    if receipts.digest(binary) != producer:
        raise ValueError("changed native recovery executable")
    prefixes = []
    for cut, medium in zip(cuts, images, strict=True):
        recover(binary, medium, cut.generations, cut.reservation)
        prefixes.append({"commands": [op[0] if op is not None else "flush" for op in cut.commands],
                         "reserved": cut.reservation, "recovered": list(cut.generations),
                         "readback_sha256": receipts.digest_bytes(medium)})
    probes = _probes(cuts, images)
    recover(binary, *probes["mirrored-deletions"], 4)
    report["repair"], repairs = _repair(work / "repair", simulator, profile, binary, probes)
    if receipts.digest(binary) != producer:
        raise ValueError("changed native recovery executable")
    return {**report, "native_reopen": True,
            "native_export_sha256": [receipts.digest_bytes(raw) for raw in exports], "prefixes": prefixes}, probes, repairs
