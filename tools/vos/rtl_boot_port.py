# SPDX-License-Identifier: Apache-2.0
"""[Live scalar loader](../../docs/hardware/fpga-bring-up.md#live-scalar-loader)."""

import re
import subprocess
import threading
from collections.abc import Sequence
from pathlib import Path

from vos import asm, image, receipts, rtl_boot


def write_image(path: Path, entry: int, tohost: int, segments: Sequence[image.LoadSegment]) -> None:
    """Send complete ELF loads, little endian, to the bootstrap AXI master."""
    with path.open("w", encoding="ascii") as stream:
        print(f"{entry:x} {tohost:x}", file=stream)
        for segment in segments:
            if segment.address % 8:
                raise rtl_boot.LoaderError("misaligned segment")
            for i in range(0, len(segment.data), 8):
                data = int.from_bytes(segment.data[i:i + 8], "little")
                print(f"{segment.address + i:x} {data:x}", file=stream)


def readback(path: Path, segments: Sequence[image.LoadSegment]) -> rtl_boot.Readback:
    """Recover physical loads from a full SRAM dump, including space between loads."""
    header, *rows = path.read_text(encoding="ascii").splitlines()
    epoch, config, reset, writes, entry, base = header.split()
    if (int(base, 16) != asm.TEXT_BASE or len(rows) != 2048 or reset not in ("0", "1")
            or writes not in ("0", "1")):
        raise rtl_boot.LoaderError("invalid physical snapshot")
    ram = bytearray()
    tags = []
    for row in rows:
        if re.fullmatch(r"[0-9a-fA-F] [0-9a-fA-F]{64}", row) is None:
            raise rtl_boot.LoaderError("invalid SRAM row")
        mask, word = row.split()
        tags.extend(asm.TEXT_BASE + len(ram) + 8 * i for i in range(4) if int(mask, 16) & (1 << i))
        ram.extend(int(word, 16).to_bytes(32, "little"))
    observed = []
    for segment in segments:
        begin = segment.address - asm.TEXT_BASE
        end = begin + len(segment.data)
        if not 0 <= begin < end <= len(ram):
            raise rtl_boot.LoaderError("transfer outside scalar SRAM")
        observed.append(image.LoadSegment(segment.address, segment.flags, bytes(ram[begin:end])))
        ram[begin:end] = bytes(end - begin)
    if any(ram):
        raise rtl_boot.LoaderError("nonzero data outside the loads")
    return rtl_boot.Readback(int(epoch), config.lower(), reset == "1", writes == "1",
                             int(entry, 16), tuple(observed), tuple(tags))


class ScalarPort:
    """One reset-held simulation per load. Only the matching epoch may start fetch."""

    def __init__(self, binary: Path, output: Path, tohost: int) -> None:
        self.binary = binary
        self.output = output
        self.tohost = tohost
        self.epoch = 0
        self.control = ""
        self.state = "idle"
        self.process: subprocess.Popen[str] | None = None
        self.segments: list[image.LoadSegment] = []
        self.snapshots: dict[str, str] = {}
        self.held: list[int] = []

    def begin(self) -> int:
        if self.state != "idle":
            raise rtl_boot.LoaderError("loader already active")
        self.epoch += 1
        self.segments.clear()
        self.case = self.output / (self.control or "boot-fixture")
        self.case.mkdir()
        self.state = "loading"
        return self.epoch

    def write(self, attempt: int, segment: image.LoadSegment) -> int:
        if self.state != "loading" or attempt != self.epoch or segment.address % 8:
            raise rtl_boot.LoaderError("invalid loader write")
        self.segments.append(segment)
        return len(segment.data)

    def seal(self, attempt: int, entry: int) -> rtl_boot.Readback:
        if self.state != "loading" or attempt != self.epoch:
            raise rtl_boot.LoaderError("invalid seal")
        self.state = "sealing"
        write_image(self.case / "image.txt", entry, self.tohost, self.segments)
        args = [str(self.binary), "+client", "+traps", f"+boot_epoch={attempt}"]
        if self.control:
            args.append(f"+{self.control}")
        self.process = subprocess.Popen(args, cwd=self.case, text=True, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.timer = threading.Timer(30, self.process.kill)
        self.timer.start()
        output = self.process.stdout
        if output is None or output.readline() != f"SEALED {attempt}\n":
            raise rtl_boot.LoaderError("core failed to seal its SRAM")
        self.state = "sealed"
        path = self.case / "readback.txt"
        self.snapshots[self.case.name] = receipts.digest(path)
        return readback(path, self.segments)

    def _finish(self, epoch: int) -> bool:
        process = self.process
        if process is None:
            raise rtl_boot.LoaderError("no pending simulation")
        try:
            log, _ = process.communicate(f"{epoch}\n")
        finally:
            self.timer.cancel()
            self.process = None
            if process.poll() is None:
                process.kill()
                process.wait()
        (self.case / "check.log").write_text(log, encoding="utf-8")
        if process.returncode:
            raise rtl_boot.LoaderError(f"simulation failed: {log}")
        messages = [line for line in log.splitlines() if not line.startswith("- ")]
        if messages == [f"HELD {self.epoch}"]:
            self.held.append(self.epoch)
            return False
        if epoch != self.epoch or not messages or not messages[0].startswith("F "):
            raise rtl_boot.LoaderError("unexpected execution while checking reset")
        return True

    def release(self, attempt: int) -> bool:
        if self.state != "sealed" or attempt != self.epoch:
            return False
        self.state = "released"
        return self._finish(attempt)

    def abort(self, attempt: int) -> None:
        if attempt == self.epoch and self.state != "idle":
            if self.process is not None:
                self._finish(0)
            self.state = "idle"
