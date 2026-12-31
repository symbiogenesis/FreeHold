# SPDX-License-Identifier: Apache-2.0
"""Deliver untrusted reopened replies through a [single PIO service](../../interfaces/block-device-contract.md#bus-access-and-authority)."""

import json
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from vos import dialect, jsonc, storage_resident_join
from vos import storage_integrity_cases as paths
from vos.storage_resident_pio import POLL_LIMIT

if TYPE_CHECKING:
    from pathlib import Path

    from vos.copy_activation import Controller
    from vos.storage_resident_pio import Effect


# One sector holds the short witness and the occupied prefixes of at most three
# native replies. Include four zero padding bytes before the second length to
# keep the transfers aligned despite the 788-byte in-memory stride.
_SPANS = ((paths.WITNESS, 72), (paths.OBJECTS, 168), (paths.OBJECTS + 784, 56),
          (paths.OBJECTS + 1576, 24))
SECTOR = sum(size for _, size in _SPANS)
APERTURE = 256 + SECTOR
STAGING = max(offset + size for offset, size in _SPANS) - paths.WITNESS
type Refusal = Literal["geometry", "timeout"]


def _sector(case: paths.Case) -> bytes:
    if len(case.steps) > 2 or any(len(step) != 32 for step in case.steps) or not 1 <= len(case.objects) <= 3:
        raise ValueError("unrepresentable integrity reply")
    block = bytearray(SECTOR)
    struct.pack_into("<I64s", block, 0, len(case.steps), b"".join(case.steps))
    for i, obj in enumerate(case.objects):
        offset, capacity = ((72, 164), (244, 48), (296, 20))[i]
        if len(obj) > capacity:
            raise ValueError("unrepresentable integrity reply")
        struct.pack_into("<I", block, offset, len(obj))
        block[offset + 4:offset + 4 + len(obj)] = obj
    return bytes(block)


def initial(case: paths.Case) -> bytes:
    """Keep only trusted inputs, expected status and poisoned public reply in the ELF."""
    row = case.row()
    return row[:paths.WITNESS] + bytes(paths.REPLY - paths.WITNESS) + row[paths.REPLY:]


def _sender(base: int, count: int) -> Controller:
    """Stackless sentry with one raw device grant and one bounded staging grant."""
    lines = [".text", "_start:"]
    for offset, value in ((0, 1), (8, SECTOR), (16, count), (24, 0)):
        lines += ["fence iorw, iorw", f"ld x6, {offset}(c9)", "fence iorw, iorw",
                  f"li x5, {value}", "bne x5, x6, refuse"]
    lines += [f"li x5, {count}", "bgeu x11, x5, refuse",
              "fence iorw, iorw", "sd x11, 40(c9)", "fence iorw, iorw", "li x5, 1",
              "fence iorw, iorw", "sd x5, 48(c9)", "fence iorw, iorw",
              f"li x7, {POLL_LIMIT}", "poll:", "fence iorw, iorw", "ld x6, 24(c9)", "fence iorw, iorw",
              "li x5, 2", "beq x6, x5, done", "li x5, 1", "bne x6, x5, refuse",
              "addi x7, x7, -1", "bnez x7, poll", "j refuse", "done:",
              "fence iorw, iorw", "ld x6, 32(c9)", "fence iorw, iorw", "bnez x6, refuse",
              "cincoffsetimm c13, c9, 256"]
    for offset, length in _SPANS:
        lines += [f"li x5, {offset - paths.WITNESS}", "cincoffset c12, c10, x5",
                  f"li x7, {length // 8}", "cjal c17, copy"]
    lines += ["li x5, 1", "fence iorw, iorw", "sd x5, 56(c9)", "fence iorw, iorw",
              "li x10, 1", "j finish", "refuse:", "li x10, 0",
              "finish:", "cclear 0, 0xfbfd", "cclear 1, 0xffff", "ret",
              "copy:", "fence iorw, iorw", "ld x6, 0(c13)", "fence iorw, iorw", "sd x6, 0(c12)",
              "cincoffsetimm c13, c13, 8", "cincoffsetimm c12, c12, 8", "addi x7, x7, -1",
              "bnez x7, copy", "cjr c17"]
    return storage_resident_join._assemble("\n".join(lines) + "\n", base)


@dataclass(frozen=True)
class Transport:
    device: int
    size: int
    program: Controller
    profile: bytes


def build(profile: Path, base: int, cases: list[paths.Case]) -> Transport:
    root = jsonc.load(profile)
    if not isinstance(root, dict) or not isinstance(platform := root.get("platform"), dict):
        raise TypeError("missing integrity platform")
    if not isinstance(disk := platform.get("blkdev"), dict) or disk.get("supported") is not True:
        raise ValueError("missing integrity device")
    address, size = disk.get("base"), disk.get("size")
    if (type(address) is not int or address % 8 or type(size) is not int or size < APERTURE
            or not 0 <= address < address + size <= 1 << 36
            or not 0 < len(cases) * SECTOR <= 8192):
        raise ValueError("invalid integrity geometry")
    disk["block_bytes"] = SECTOR
    disk["block_count"] = len(cases)
    disk["backing"] = [byte for case in cases for byte in _sector(case)]
    return Transport(address, size, _sender(base, len(cases)), json.dumps(root, sort_keys=True).encode())


def refusal(sender: Transport, control: Refusal) -> Transport:
    """Change only the device input, preserving the original sender and reader code."""
    profile = json.loads(sender.profile)
    disk = profile["platform"]["blkdev"]
    if control == "geometry":
        disk["block_count"] -= 1
        del disk["backing"][-SECTOR:]
    else:
        disk["read_steps"] = 100000
    return Transport(sender.device, sender.size, sender.program, json.dumps(profile, sort_keys=True).encode())


class DeviceLoads:
    """Bind each sender LD to its address, read record and untagged register result."""

    def __init__(self) -> None:
        self.loads = {dialect.encode("ld", [6, offset, reg], 0): (reg, offset)
                      for reg, offset in ((9, 0), (9, 8), (9, 16), (9, 24), (9, 32), (13, 0))}
        self.address: int | None = None
        self.value: int | None = None

    def retire(self, word: int, registers: dict[int, tuple[int, int]]) -> None:
        if self.address is not None or self.value is not None:
            raise ValueError("missing integrity PIO load effect")
        if word in self.loads:
            base, offset = self.loads[word]
            tag, capability = registers.get(base, (0, 0))
            if not tag:
                raise ValueError("untagged integrity PIO load base")
            self.address = (capability & ((1 << 36) - 1)) + offset

    def effect(self, kind: str, fields: tuple[int, ...]) -> None:
        if self.address is not None:
            if kind != "R" or fields[:3] != (self.address, 8, 0):
                raise ValueError("wrong integrity PIO load")
            self.address = None
            self.value = fields[3]
        elif self.value is not None:
            if kind != "X" or fields != (6, 0, self.value):
                raise ValueError("wrong integrity PIO load result")
            self.value = None
        elif kind == "R":
            raise ValueError("unexpected integrity PIO load")


def verify_refusal(events: list[Effect], device: int, count: int, control: Refusal) -> None:
    expected = [("R", device, 1), ("R", device + 8, SECTOR)]
    if control == "geometry":
        expected.append(("R", device + 16, count - 1))
    else:
        expected += [("R", device + 16, count), ("R", device + 24, 0),
                     ("W", device + 40, 0), ("W", device + 48, 1)]
        expected += [("R", device + 24, 1)] * POLL_LIMIT
    if events != expected:
        raise ValueError("wrong integrity transport refusal")


def verify(events: list[Effect], device: int, row: int, cases: list[paths.Case], index: int) -> None:
    """Match the MMIO sequence and each scattered write with the original expanded case."""
    records = iter(events)

    def expect(kind: str, address: int, value: int) -> None:
        if next(records, None) != (kind, address, value):
            raise ValueError(f"wrong integrity transport effect at {address:#x}")

    for offset, value in ((0, 1), (8, SECTOR), (16, len(cases)), (24, 0)):
        expect("R", device + offset, value)
    expect("W", device + 40, index)
    expect("W", device + 48, 1)
    for _ in range(POLL_LIMIT):
        status = next(records, None)
        if status == ("R", device + 24, 2):
            break
        if status != ("R", device + 24, 1):
            raise ValueError("wrong integrity transport status")
    else:
        raise ValueError("integrity transport timeout")
    expect("R", device + 32, 0)
    expanded = cases[index].row()
    source = device + 256
    for offset, size in _SPANS:
        for pos in range(offset, offset + size, 8):
            value = int.from_bytes(expanded[pos:pos + 8], "little")
            expect("R", source, value)
            expect("W", row + pos, value)
            source += 8
    expect("W", device + 56, 1)
    if next(records, None) is not None:
        raise ValueError("surplus integrity transport activity")
