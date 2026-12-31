# SPDX-License-Identifier: Apache-2.0
"""Serialized bootstrap reads of the two native volumes on the [modeled device](../../interfaces/block-device-contract.md#register-layout)."""

import json
from collections.abc import Iterator
from pathlib import Path

from vos import jsonc
from vos.storage_resident_tree import READS, REDO_READS, SECTOR, VOLUME

SECTORS = VOLUME // SECTOR
SNAPSHOT = sum(count for _, count in READS) * SECTOR
REDO_SNAPSHOT = sum(count for _, count in REDO_READS) * SECTOR
POLL_LIMIT = 64
FENCE = 0x0ff0000f


def device(profile: Path, trees: tuple[bytes, ...]) -> tuple[int, int, bytes]:
    """Keep the frozen platform except for device geometry and the published backing."""
    root = jsonc.load(profile)
    if not isinstance(root, dict) or not isinstance(platform := root.get("platform"), dict):
        raise TypeError("missing platform")
    if not isinstance(disk := platform.get("blkdev"), dict) or disk.get("supported") is not True:
        raise ValueError("missing block device")
    base, size = disk.get("base"), disk.get("size")
    if (type(base) is not int or type(size) is not int or base % 8 or size < 256 + SECTOR or
            len(trees) != 2 or any(len(t) < VOLUME for t in trees)):
        raise ValueError("invalid two-volume geometry")
    disk["block_bytes"] = SECTOR
    disk["block_count"] = 2 * SECTORS
    disk["backing"] = [byte for t in trees for byte in t[-VOLUME:]]
    return base, size, json.dumps(root, sort_keys=True).encode()


def bootstrap(slot: int, *, redo: bool = False) -> list[str]:
    """c9 is the device, c10 the writable snapshot. The clients receive read-only grants."""
    lines: list[str] = []
    if slot == 0:
        for offset, value in ((0, 1), (8, SECTOR), (16, 2 * SECTORS), (24, 0)):
            lines += ["fence iorw, iorw", f"ld x6, {offset}(c9)", "fence iorw, iorw",
                      f"li x5, {value}", "bne x5, x6, refuse"]
    for start, count in REDO_READS if redo else READS:
        lines += [f"li x11, {slot * SECTORS + start}", f"li x12, {count}", "cjal c17, read_span"]
    return lines


def reader() -> list[str]:
    return [
        "read_span:", "fence iorw, iorw", "sd x11, 40(c9)", "fence iorw, iorw",
        "li x5, 1", "fence iorw, iorw", "sd x5, 48(c9)", "fence iorw, iorw",
        f"li x7, {POLL_LIMIT}", "pio_poll:", "fence iorw, iorw", "ld x6, 24(c9)", "fence iorw, iorw",
        "li x5, 2", "beq x6, x5, pio_done", "li x5, 1", "bne x6, x5, refuse",
        "addi x7, x7, -1", "bnez x7, pio_poll", "j refuse", "pio_done:",
        "fence iorw, iorw", "ld x6, 32(c9)", "fence iorw, iorw", "bnez x6, refuse",
        "cincoffsetimm c13, c9, 256", f"li x7, {SECTOR // 8}", "pio_word:",
        "fence iorw, iorw", "ld x6, 0(c13)", "fence iorw, iorw", "sd x6, 0(c10)",
        "cincoffsetimm c13, c13, 8", "cincoffsetimm c10, c10, 8", "addi x7, x7, -1", "bnez x7, pio_word",
        "li x5, 1", "fence iorw, iorw", "sd x5, 56(c9)", "fence iorw, iorw",
        "addi x11, x11, 1", "addi x12, x12, -1", "bnez x12, read_span", "cjr c17",
    ]


type Effect = tuple[str, int, int]


def completion(records: Iterator[Effect], device_base: int) -> None:
    """All three [commands](../../interfaces/block-device-contract.md#register-layout) share this handshake."""
    for _ in range(POLL_LIMIT):
        status = next(records, None)
        if status == ("R", device_base + 24, 2):
            break
        if status != ("R", device_base + 24, 1):
            raise ValueError("unexpected storage device status")
    else:
        raise ValueError("storage device timeout")
    if next(records, None) != ("R", device_base + 32, 0):
        raise ValueError("unexpected storage device result")


def verify(events: list[Effect], device_base: int, destinations: tuple[int, int],
           trees: tuple[bytes, ...], *, redo: bool = False) -> list[int]:
    """Match every register and staging word to the published medium before either client starts."""
    records = iter(events)
    blocks: list[int] = []

    def expect(kind: str, address: int, value: int) -> None:
        if next(records, None) != (kind, address, value):
            raise ValueError(f"unexpected storage device or snapshot effect at {address:#x}")

    for offset, value in ((0, 1), (8, SECTOR), (16, 2 * SECTORS), (24, 0)):
        expect("R", device_base + offset, value)
    for slot, (destination, tree) in enumerate(zip(destinations, trees, strict=True)):
        dst = destination
        volume = tree[-VOLUME:]
        for first, count in REDO_READS if redo else READS:
            for sector in range(first, first + count):
                block = slot * SECTORS + sector
                expect("W", device_base + 40, block)
                expect("W", device_base + 48, 1)
                completion(records, device_base)
                for offset in range(0, SECTOR, 8):
                    start = sector * SECTOR + offset
                    word = int.from_bytes(volume[start:start + 8], "little")
                    expect("R", device_base + 256 + offset, word)
                    expect("W", dst, word)
                    dst += 8
                expect("W", device_base + 56, 1)
                blocks.append(block)
    if next(records, None) is not None:
        raise ValueError("surplus storage device activity")
    return blocks
