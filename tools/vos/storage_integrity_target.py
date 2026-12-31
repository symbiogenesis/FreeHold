# SPDX-License-Identifier: Apache-2.0
"""Run the [isolated reader](../../components/storage/README.md#purecap-reader-acceptance) on focused Sail."""

import hashlib
import json
import struct
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

from vos import (
    assembly_sources,
    compiler_diff,
    compiler_provenance,
    copy_switch,
    fixed_composition,
    image,
    python_dependencies,
    receipts,
    shared_simulator,
    simulator_build,
    storage_resident_join,
    trace,
)
from vos import storage_integrity_cases as paths
from vos import storage_integrity_pio as pio
from vos.atomic import atomic_path
from vos.copy_activation import Controller
from vos.holdfast_packet_caller import _BACKWARD, _FORWARD, _data_capability
from vos.storage_resident_pio import FENCE, Effect
from vos.storage_target_join import PLACEMENT, PROFILE

_BASE = 0x80000000
_READER = _BASE + 0x10000
_CRYPTO = _BASE + 0x20000
_PRIVATE = _BASE + 0x30000
_RSTACK = _BASE + 0x40000
_CSTACK = _BASE + 0x50000
_HTIF = _BASE + 0x60000
_PIO = _BASE + 0x70000
_ROWS = _BASE + 0x100000
_STACK = 4096
_SOURCE = "components/storage/test/integrity_target.c"
_IMPORT = "components/storage/test/integrity_import.s"
_CALLS = {10: (0, 32, 2), 11: (32, 32, 2), 13: (paths.WITNESS, 520, 2),
          14: (paths.OBJECTS, 2368, 2), 16: (paths.REPLY, paths.REPLY_BYTES, 6)}


def _reader(raw: str, imports: str) -> Controller:
    # Drop only the final refusing definition. Require the actual reader to call
    # the import directly and the bridge to call the reader exactly once.
    marker = ".globl vos_sha256\nvos_sha256:\n"
    body, found, tail = raw.partition(marker)
    if (not found or ".globl " in tail or
            [s.strip() for s in body.splitlines() if "vos_sha256" in s] != ["cjal cra, vos_sha256"] or
            body.count("cjal cra, vos_storage_integrity_read_entry") != 1):
        raise ValueError("unexpected compiled integrity imports")
    return storage_resident_join._assemble(imports + "\n" + body, _READER)


def _compile(root: Path, work: Path, compiler: Path) -> tuple[Controller, Controller]:
    flags = [str(compiler), "-Werror", "-fverifiedos-typed", "-DVOS_STORAGE_TARGET",
             *(f"-I{root / p}" for p in paths.INCLUDES),
             "-fverifiedos-profile", str(root / PROFILE), "-fverifiedos-composition", str(root / PLACEMENT)]
    result = compiler_diff.compile_c(flags, root / _SOURCE, work / "reader", timeout=180)
    if result.stream is None:
        raise ValueError(f"integrity reader compilation: {result.diagnostics}")
    reader = _reader(compiler_diff.normalize(result.stream), (root / _IMPORT).read_text(encoding="utf-8"))
    crypto = storage_resident_join._compile(root, work, compiler, root / "components/storage/src/crypto_core.c")
    return reader, storage_resident_join._assemble(crypto, _CRYPTO)


def _controller(reader: Controller, crypto: Controller, count: int, sender: pio.Transport) -> Controller:
    lines = [".text", "_start:", "cmove c4, c1"]

    def grant(reg: int, base: int, size: int, mask: int, source: int = 4) -> None:
        lines.extend([f"li x5, {base}", f"cincoffset c{reg}, c{source}, x5" if source != 4
                      else f"csetaddr c{reg}, c4, x5", f"li x5, {size}", f"csetbounds c{reg}, c{reg}, x5",
                      f"li x5, {mask}", f"candperm c{reg}, c{reg}, x5"])

    grant(31, _PRIVATE, 512, 0xfe)
    for offset, base, size, mask in ((24, _CSTACK, _STACK, 0xfe), (32, _RSTACK, _STACK, 0xfe),
                                     (40, _HTIF, 8, 6), (64, _ROWS, count * paths.STRIDE, 6),
                                     (88, sender.device, pio.APERTURE, 6)):
        grant(7, base, size, mask)
        lines.append(f"sc c7, {offset}(c31)")
    for offset, base, size, entry, mask in (
        (48, _CRYPTO, len(crypto.text), crypto.symbols["vos_sha256"][1], 0x102),
        (56, _READER, len(reader.text), _READER, 0x102),
        (96, _PIO, len(sender.program.text), _PIO, 0x102),
        (72, _BASE, 4096, "edge", 0x9cb),
        (0, _BASE, 4096, "trap", 0x9ca),
    ):
        lines += ["auipcc c7, 0", f"li x5, {base}", "csetaddr c7, c7, x5", f"li x5, {size}",
                  "csetbounds c7, c7, x5", f"li x5, {entry}", "csetaddr c7, c7, x5",
                  f"li x5, {mask}", "candperm c7, c7, x5"]
        if offset:
            lines += ["csealentry c7, c7", f"sc c7, {offset}(c31)"]
    lines += ["cspecialrw cnull, mtcc, c7", "li x6, 0", "cspecialrw cnull, mepcc, c6", "cspecialrw cnull, mtdc, c31",
              "li x5, local_dispatch", "csetaddr c7, c7, x5", "cjr c7", "local_dispatch:",
              "li x5, 1", "sd x5, 8(c31)", "dispatch:", "ld x8, 16(c31)", "slli x8, x8, 12",
              "lc c6, 64(c31)", "cincoffset c6, c6, x8", "sc c6, 80(c31)"]
    grant(10, paths.WITNESS, pio.STAGING, 6, 6)
    lines += ["lc c9, 88(c31)", "ld x11, 16(c31)", "lc c1, 96(c31)",
              "cclear 0, 0xf1fd", "cclear 1, 0xffff", "call_pio:", "cjalr c1, c1, 0",
              "return_pio:", "cspecialrw c31, mtdc, cnull", "cgettag x7, c10", "bnez x7, refuse",
              "li x7, 1", "bne x10, x7, refuse", "lc c6, 80(c31)", "lc c2, 32(c31)",
              "lc c7, 72(c31)", "sc c7, 0(c2)", f"li x5, {_STACK}", "cincoffset c2, c2, x5"]
    for reg, (offset, size, mask) in _CALLS.items():
        grant(reg, offset, size, mask, 6)
    lines += ["ld x12, 64(c6)", "ld x15, 72(c6)", "ld x17, 80(c6)", "lc c1, 56(c31)",
              "cclear 0, 0x3f9", "cclear 1, 0xfffc", "call_reader:", "cjalr c1, c1, 0",
              "return_reader:", "cspecialrw c31, mtdc, cnull", "cgettag x7, c10", "bnez x7, refuse",
              "lc c2, 32(c31)", *copy_switch._scrub("clear_reader", 2, _STACK),
              "lc c6, 80(c31)", "ld x7, 88(c6)", "addiw x10, x10, 0", "bne x10, x7, refuse",
              "ld x8, 16(c31)", "addi x8, x8, 1", "sd x8, 16(c31)", f"li x7, {count}", "bne x7, x8, dispatch",
              "li x10, 0", "j finish",
              "edge:", *storage_resident_join._check_caller(reader, "resume"),
              "cgettag x7, c11", "bnez x7, refuse", "li x7, 784", "bltu x7, x11, refuse",
              "li x7, 16", "bltu x11, x7, refuse", "li x6, 32",
              *storage_resident_join._narrow(10, "x11", 2), *storage_resident_join._narrow(12, "x6", 6),
              "sc c1, 256(c31)", "li x5, 1", "sd x5, 0(c31)", "li x5, 2", "sd x5, 8(c31)",
              "lc c2, 24(c31)", *copy_switch._scrub("prepare", 2, _STACK),
              "la c7, local_call", "li x5, 0xffe", "candperm c7, c7, x5", "cjr c7", "local_call:",
              "lc c1, 48(c31)", "cclear 0, 0xe3f9", "cclear 1, 0xffff", "call_sha:", "cjalr c1, c1, 0",
              "return_sha:", "cspecialrw c31, mtdc, cnull", *copy_switch._check(0, 1), *copy_switch._check(8, 2),
              "cgettag x7, c10", "bnez x7, refuse", "li x7, 1", "bne x10, x7, refuse",
              "lc c2, 24(c31)", *copy_switch._scrub("clear_sha", 2, _STACK),
              "lc c2, 32(c31)", "lc c1, 256(c31)", "sc cnull, 256(c31)", "sd x0, 0(c31)", "sd x10, 8(c31)",
              "cclear 0, 0xfbf9", "cclear 1, 0xffff", "ret",
              "trap:", "li x6, 0", "cspecialrw cnull, mepcc, c6", "li x10, 111", "j finish", "refuse:", "li x10, 91",
              "finish:", "cspecialrw c31, mtdc, cnull", "lc c7, 40(c31)",
              "lc c2, 32(c31)", *copy_switch._scrub("discard_reader", 2, _STACK),
              "lc c2, 24(c31)", *copy_switch._scrub("discard_sha", 2, _STACK),
              *copy_switch._scrub("discard", 31, 512), "cspecialrw cnull, mtdc, c5",
              "cclear 0, 0xfb7f", "cclear 1, 0xffff", "report:", "slli x10, x10, 1",
              "ori x10, x10, 1", "sd x10, 0(c7)", "halt:", "j halt"]
    return storage_resident_join._assemble("\n".join(lines) + "\n", _BASE, reservation=4096)


def _image(work: Path, reader: Controller, crypto: Controller, cases: list[paths.Case],
           sender: pio.Transport) -> tuple[Path, Controller]:
    switch = _controller(reader, crypto, len(cases), sender)
    sections = [
        image.FixedSection(".switch", _BASE, switch.text.ljust(4096, b"\0"), executable=True),
        image.FixedSection(".reader", _READER, reader.text, executable=True),
        image.FixedSection(".crypto", _CRYPTO, crypto.text, executable=True),
        image.FixedSection(".pio", _PIO, sender.program.text, executable=True),
        image.FixedSection(".private", _PRIVATE, bytes(512), writable=True),
        image.FixedSection(".reader.stack", _RSTACK, bytes(_STACK), writable=True),
        image.FixedSection(".crypto.stack", _CSTACK, bytes(_STACK), writable=True),
        image.FixedSection(".report", _HTIF, bytes(8), writable=True),
        image.FixedSection(".cases", _ROWS, b"".join(pio.initial(case) for case in cases), writable=True),
    ]
    elf = work / "integrity.elf"
    image.write_elf(elf, sections, {"tohost": (".report", _HTIF)}, _BASE)
    return elf, switch


class _Observer:
    def __init__(self, switch: Controller, reader: Controller, crypto: Controller, cases: list[paths.Case],
                 sender: pio.Transport, refusal: pio.Refusal | None = None) -> None:
        self.cases = cases
        self.refusal = refusal
        self.device = sender.device
        self.device_end = sender.device + sender.size
        self.loads = pio.DeviceLoads()
        self.events: list[Effect] = []
        self.fence: int | None = None
        self.last_pc = 0
        self.words = {base + 4 * i: value
                      for base, program in ((_BASE, switch), (_READER, reader), (_CRYPTO, crypto), (_PIO, sender.program))
                      for i, (value,) in enumerate(struct.iter_unpack("<I", program.text))}
        self.labels = {switch.symbols[label][1]: label for label in
                       ("call_reader", "call_sha", "return_reader", "return_sha", "clear_reader", "clear_sha",
                        "call_pio", "return_pio", "finish")}
        self.labels[_PIO] = "pio"
        self.sender_size = len(sender.program.text)
        self.labels.update({reader.symbols[label][1]: label for label in
                            ("integrity_target", "vos_storage_integrity_read_entry", "resume")})
        self.labels[crypto.symbols["vos_sha256"][1]] = "sha"
        self.entries = {
            "call_reader": (_READER, len(reader.text), _READER, _RSTACK, 17),
            "call_sha": (_CRYPTO, len(crypto.text), crypto.symbols["vos_sha256"][1], _CSTACK, 12),
        }
        self.transfer: tuple[int, int] | None = None
        self.registers: dict[int, tuple[int, int]] = {0: (0, 0)}
        self.expected_store: tuple[int, int, int, int] | None = None
        self.index = -1
        self.order: int | None = None
        self.pc = self.count = self.hashed = self.cleared = 0
        self.state = "start"
        self.writes: list[tuple[int, int, int, int]] = []
        self.message = bytearray()
        self.digest = bytearray()
        self.source = self.destination = 0
        self.results: list[dict[str, object]] = []

    def _require(self, state: str) -> None:
        if self.state != state:
            raise ValueError(f"integrity case {self.index}: expected {state}, saw {self.state} at {self.pc:#x}")

    def _register(self, reg: int, tag: int, value: int) -> None:
        if self.registers.get(reg) != (tag, value):
            raise ValueError(f"integrity case {self.index}: unexpected x{reg} at {self.pc:#x}, "
                             f"expected {(tag, value)}, saw {self.registers.get(reg)}")

    def _enter(self) -> None:
        self._require("delivered")
        self.index += 1
        if self.index >= len(self.cases):
            raise ValueError("extra integrity call")
        case = self.cases[self.index]
        row = _ROWS + self.index * paths.STRIDE
        for reg, (offset, size, mask) in _CALLS.items():
            self._register(reg, 1, _data_capability(row + offset, size, 1 if mask == 2 else 2))
        for reg, value in ((12, case.depth), (15, len(case.objects)), (17, case.capacity)):
            self._register(reg, 0, value)
        self.hashed = 0
        self.writes.clear()
        self.state = "bridge"

    def _hash(self) -> None:
        self._require("read")
        case = self.cases[self.index]
        if self.hashed >= case.hashes:
            raise ValueError("unexpected SHA call")
        n = len(case.objects[self.hashed])
        self._register(11, 0, n)
        self.source = self.registers.get(10, (0, 0))[1] & ((1 << 36) - 1)
        self.destination = self.registers.get(12, (0, 0))[1] & ((1 << 36) - 1)
        limit = self.source + n
        end = self.destination + 32
        if (min(self.source, self.destination) < _RSTACK + 24 or max(limit, end) > _RSTACK + _STACK
                or (self.source < end and self.destination < limit)):
            raise ValueError("overlapping or out-of-stack hash grants")
        self._register(10, 1, _data_capability(self.source, n, 1))
        self._register(12, 1, _data_capability(self.destination, 32, 2))
        self.message.clear()
        self.digest.clear()
        self.state = "hash"

    def _visit(self, name: str) -> None:
        if name == "call_pio":
            self._require("start")
            if self.index + 1 >= len(self.cases):
                raise ValueError("extra integrity PIO call")
            row = _ROWS + (self.index + 1) * paths.STRIDE
            self._register(1, 1, _data_capability(_PIO, self.sender_size, 10) | _FORWARD)
            self._register(9, 1, _data_capability(self.device, pio.APERTURE, 2))
            self._register(10, 1, _data_capability(row + paths.WITNESS, pio.STAGING, 2))
            self._register(11, 0, self.index + 1)
            for i in (*range(2, 9), *range(12, 32)):
                self._register(i, 0, 0)
            self.transfer = _PIO, self.pc + 4
            self.state = "dispatch_pio"
        elif name == "pio":
            self._require("dispatch_pio")
            self.state = "pio"
        elif name == "return_pio":
            self._require("pio")
            self._register(10, 0, int(self.refusal is None))
            for i in (*range(2, 10), *range(11, 32)):
                self._register(i, 0, 0)
            if self.refusal is not None:
                pio.verify_refusal(self.events, self.device, len(self.cases), self.refusal)
                self.state = "refused"
                return
            index = self.index + 1
            pio.verify(self.events, self.device, _ROWS + index * paths.STRIDE, self.cases, index)
            self.events.clear()
            self.state = "delivered"
        elif name in self.entries:
            self._require("delivered" if name == "call_reader" else "read")
            base, size, entry, stack, last = self.entries[name]
            self._register(1, 1, (_data_capability(base, size, 10) + entry - base) | _FORWARD)
            self._register(2, 1, _data_capability(stack, _STACK, 9) + _STACK)
            for i in (*range(3, 10), *range(last + 1, 32)):
                self._register(i, 0, 0)
            self.transfer = entry, self.pc + 4
        elif name == "integrity_target":
            self._enter()
        elif name == "vos_storage_integrity_read_entry":
            self._require("bridge")
            self.state = "read"
        elif name == "sha":
            self._hash()
        elif name == "return_sha":
            self._require("hash")
            self._register(10, 0, 1)
            if (self.message != self.cases[self.index].objects[self.hashed]
                    or self.digest != hashlib.sha256(self.message).digest()):
                raise ValueError("wrong protected SHA input or digest")
            self.hashed += 1
            self.state = "clear_sha"
        elif name == "resume":
            self._require("resume")
            self.state = "read"
        elif name == "return_reader":
            self._require("read")
            case = self.cases[self.index]
            self._register(10, 0, case.status % (1 << 64))
            if self.hashed != case.hashes or self.writes != case.writes():
                raise ValueError(f"{case.name}: unexpected path work or output stores")
            self.results.append({"slot": case.slot, "case": case.name, "status": case.status, "sector": self.index,
                                 "sha_calls": self.hashed, "output_stores": len(self.writes),
                                 "payload": case.output.hex()})
            self.state = "clear_reader"
        elif name == "finish":
            if self.refusal is not None:
                self._require("refused")
                if self.index != -1 or self.writes or self.hashed:
                    raise ValueError("reader executed after transport refusal")
                self._register(10, 0, 91)
            else:
                self._require("start")
                if self.index + 1 != len(self.cases):
                    raise ValueError("missing integrity cases")
                self._register(10, 0, 0)
            self.state = "finish"

    def _memory(self, kind: str, fields: tuple[int, ...]) -> None:
        address, width, tag, value = fields
        limit = address + width
        label = self.labels.get(self.pc)
        if width not in (1, 2, 4, 8):
            raise ValueError("invalid integrity memory width")
        if _PIO <= self.pc < _PIO + self.sender_size:
            self._require("pio")
            if tag or width != 8:
                raise ValueError("wrong integrity PIO width or tag")
            if self.device <= address < limit <= self.device + pio.APERTURE:
                if self.pc != self.last_pc + 4 or self.words[self.last_pc] != FENCE:
                    raise ValueError("missing integrity PIO leading fence")
                self.fence = self.pc + 4
            self.events.append((kind, address, value))
        elif self.device < limit and address < self.device_end:
            raise ValueError("integrity device accessed outside sender")
        elif label in ("clear_reader", "clear_sha"):
            self._require(label)
            stack = _RSTACK if label == "clear_reader" else _CSTACK
            if kind != "W" or fields != (stack + self.cleared, 8, 0, 0):
                raise ValueError("unexpected stack scrub")
            self.cleared += 8
            if self.cleared == _STACK:
                self.cleared = 0
                self.state = "start" if stack == _RSTACK else "resume"
        elif _CRYPTO <= self.pc < _PRIVATE:
            self._require("hash")
            if _CSTACK <= address < limit <= _CSTACK + _STACK:
                return
            data, base = ((self.message, self.source) if kind == "R" else (self.digest, self.destination))
            if tag or width != 1 or address != base + len(data) or value > 255:
                raise ValueError("unexpected protected SHA access")
            data.append(value)
        elif _READER <= self.pc < _CRYPTO:
            if _RSTACK <= address < limit <= _RSTACK + _STACK:
                return
            row = _ROWS + self.index * paths.STRIDE
            if kind == "R" and any(row + offset <= address < limit <= row + offset + size
                                    for offset, size, mask in _CALLS.values() if mask == 2):
                return
            if kind != "W" or self.state != "read":
                raise ValueError("unexpected reader access")
            self.writes.append((address - row - paths.REPLY, width, tag, value))
        elif kind == "W" and not any(base <= address < limit <= base + size
                                     for base, size in ((_PRIVATE, 512), (_RSTACK, _STACK), (_CSTACK, _STACK))):
            raise ValueError("switch wrote outside its private grants")

    def _service(self) -> bool:
        return _READER <= self.pc < _PRIVATE or _PIO <= self.pc < _PIO + self.sender_size

    def feed(self, kind: str, order: int | None, fields: tuple[int, ...]) -> None:
        if kind == "I":
            pc, word = fields
            if self.expected_store is not None:
                raise ValueError("missing retired service store")
            if self.order is None and pc != _BASE:
                raise ValueError("unexpected first integrity instruction")
            if order is None or (self.order is not None and order != self.order + 1) or self.words.get(pc) != word:
                raise ValueError(f"integrity retirement order or word at {pc:#x}")
            if self.fence is not None and fields != (self.fence, FENCE):
                raise ValueError("missing integrity PIO trailing fence")
            self.fence = None
            self.last_pc, self.pc, self.order = self.pc, pc, order
            self.count += 1
            in_sender = _PIO <= pc < _PIO + self.sender_size
            returning = self.labels.get(pc) == "return_pio"
            if self.state == "pio" and not (in_sender or returning):
                raise ValueError("integrity sender exited outside its return link")
            if in_sender and self.state not in ("dispatch_pio", "pio"):
                raise ValueError("integrity sender instruction outside its activation")
            if in_sender or returning:
                self.loads.retire(word, self.registers)
            if self._service() and (store := storage_resident_join._store(word)) is not None:
                source, offset, base, width, capability = store
                if source not in self.registers or not self.registers.get(base, (0, 0))[0]:
                    raise ValueError("invalid service store operands")
                tag, value = self.registers[source]
                address = (self.registers[base][1] & ((1 << 36) - 1)) + offset
                self.expected_store = address, width, tag if capability else 0, value & ((1 << (8 * width)) - 1)
            if self.transfer is not None:
                entry, link = self.transfer
                if pc != entry:
                    raise ValueError("unexpected isolated entry")
                self._register(1, 1, (_data_capability(_BASE, 4096, 13) + link - _BASE) | _BACKWARD)
                self.transfer = None
            elif pc in (_READER, _PIO) or self.labels.get(pc) == "sha":
                raise ValueError("isolated entry without its sentry call")
            if pc in self.labels:
                self._visit(self.labels[pc])
        elif self.order is not None:
            if _PIO <= self.pc < _PIO + self.sender_size:
                self.loads.effect(kind, fields)
            if kind == "X":
                reg, tag, value = fields
                if not 1 <= reg <= 31:
                    raise ValueError("unexpected integrity register")
                self.registers[reg] = tag, value
            elif kind in ("R", "W"):
                if kind == "W" and self._service():
                    if self.expected_store != fields:
                        raise ValueError("service store differs from instruction")
                    self.expected_store = None
                self._memory(kind, fields)
            elif kind == "T" or (self._service() and kind in ("C", "S")):
                raise ValueError(f"trap or privileged service effect at {self.pc:#x} in case {self.index}")
        else:
            raise ValueError("integrity trace starts with an effect")


def _terminal(switch: Controller, fault: tuple[int, int] | None, code: int) -> Iterator[tuple[int, list[str]]]:
    """Exact trap effects and private state disposal through the one HTIF store."""
    zero = "0 0000000000000000"
    if fault is not None:
        saved, tval = fault
        pc = saved & ((1 << 36) - 1)
        yield pc, [f"S 31 1 {saved:016X}", "C 300 0000000000000000", "C 342 000000000000001C",
                   f"C 343 {tval:016X}", f"C 341 {pc:016X}", "T 0 28"]
        trap = switch.symbols["trap"][1]
        yield trap, [f"X 6 {zero}"]
        yield trap + 4, [f"S 31 {zero}"]
        yield trap + 8, [f"X 10 0 {code:016X}"]
        yield trap + 12, []
    pc = switch.symbols["finish"][1]
    yield pc, [f"X 31 1 {_data_capability(_PRIVATE, 512, 9):016X}"]
    htif = _data_capability(_HTIF, 8, 2)
    yield pc + 4, [f"R {_PRIVATE + 40:016X} 8 1 {htif:016X}", f"X 7 1 {htif:016X}"]
    pc += 8
    for reg, slot, base, size in ((2, 32, _RSTACK, _STACK), (2, 24, _CSTACK, _STACK), (31, 0, _PRIVATE, 512)):
        cap = _data_capability(base, size, 9)
        if slot:
            yield pc, [f"R {_PRIVATE + slot:016X} 8 1 {cap:016X}", f"X 2 1 {cap:016X}"]
            pc += 4
        yield pc, [f"X 5 0 {size // 8:016X}"]
        for offset in range(0, size, 8):
            yield pc + 4, [f"W {base + offset:016X} 8 {zero}"]
            yield pc + 8, [f"X {reg} 1 {cap + offset + 8:016X}"]
            yield pc + 12, [f"X 5 0 {(size - offset) // 8 - 1:016X}"]
            yield pc + 16, []
        pc += 20
    yield pc, [f"S 29 {zero}"]
    yield pc + 4, [f"X {r} {zero}" for r in range(1, 16) if r not in (7, 10)]
    yield pc + 8, [f"X {r} {zero}" for r in range(16, 32)]
    yield pc + 12, [f"X 10 0 {code << 1:016X}"]
    yield pc + 16, [f"X 10 0 {code << 1 | 1:016X}"]
    yield pc + 20, [f"W {_HTIF:016X} 8 0 {code << 1 | 1:016X}"]


def _terminal_records(switch: Controller, observer: _Observer, fault: tuple[int, int] | None) -> Iterator[str]:
    for pc, effects in _terminal(switch, fault, _exit(fault, observer.refusal)):
        yield f"I {pc:016X} {observer.words[pc]:08X}"
        yield from effects


def _exit(fault: tuple[int, int] | None, refusal: pio.Refusal | None) -> int:
    if fault is not None:
        return 111
    return 91 if refusal is not None else 0


def _observe(log: Path, switch: Controller, reader: Controller, crypto: Controller,
             cases: list[paths.Case], sender: pio.Transport,
             fault: tuple[int, int] | None = None, refusal: pio.Refusal | None = None) -> dict[str, Any]:
    observer = _Observer(switch, reader, crypto, cases, sender, refusal)
    records = _terminal_records(switch, observer, fault)
    first = switch.symbols["finish"][1] if fault is None else fault[0] & ((1 << 36) - 1)
    reached = False
    digest = trace.CommitDigest()
    with log.open(encoding="utf-8") as lines:
        for line in lines:
            parsed = trace.parse_commit_line(line)
            if parsed is None:
                if line[:2] in ("I ", "T ", "R ", "W ", "X ", "C ", "S "):
                    raise ValueError("malformed integrity trace")
                continue
            kind, order, fields, normalized = parsed
            digest.add(normalized)
            if not reached:
                observer.feed(kind, order, fields)
                if kind != "I" or fields[0] != first:
                    continue
                if fault is not None:
                    if first == _READER:
                        observer._enter()
                    if observer.index != (-1 if first == _PIO else 0) or observer.hashed or observer.writes:
                        raise ValueError("late fault control")
                reached = True
            elif kind == "I":
                if observer.order is None or order != observer.order + 1:
                    raise ValueError("terminal retirement gap")
                observer.order = order
                observer.count += 1
            expected = next(records, None)
            if normalized != expected:
                raise ValueError(f"integrity fault or cleanup: expected {expected}, got {normalized}")
    if not reached or next(records, None) is not None:
        raise ValueError("incomplete terminal path")
    if fault is not None:
        return {"trace_digest": digest.hexdigest(), "retired": observer.count}
    observer._require("finish")
    return {"trace_digest": digest.hexdigest(), "retired": observer.count, "cases": observer.results}


def _execute(work: Path, simulator: Path, reader: Controller, crypto: Controller,
             cases: list[paths.Case], sender: pio.Transport,
             fault: tuple[int, int] | None = None, refusal: pio.Refusal | None = None) -> dict[str, Any]:
    elf, switch = _image(work, reader, crypto, cases, sender)
    identity = receipts.digest(elf)
    profile = work / "device.json"
    profile.write_bytes(sender.profile)
    log = work / "trace.log"
    exit_code = _exit(fault, refusal)
    limit = "100000" if exit_code else "8000000"
    with log.open("wb") as stream:
        result = subprocess.run([simulator, "--config", profile, "--inst-limit", limit,
                                 "--trace-commit", elf], stdout=stream, stderr=subprocess.STDOUT, cwd=work,
                                timeout=240, check=False)
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 1024))
        tail = stream.read().decode()
    report = _observe(log, switch, reader, crypto, cases, sender, fault, refusal)
    verdict = ("fail" if exit_code else "pass", exit_code)
    if (result.returncode != int(bool(exit_code)) or profile.read_bytes() != sender.profile
            or compiler_diff.htif_verdict(tail, result.returncode)[:2] != verdict or receipts.digest(elf) != identity):
        raise ValueError(f"integrity target failed: {tail}")
    report.update(elf_sha256=identity, htif_exit=verdict[1], device_profile_sha256=receipts.digest(profile))
    return report


def _controls(work: Path, simulator: Path, reader: Controller, crypto: Controller,
              cases: list[paths.Case], sender: pio.Transport) -> dict[str, Any]:
    reports = {}
    refusals: tuple[pio.Refusal, ...] = ("geometry", "timeout")
    for refusal in refusals:
        directory = work / refusal
        directory.mkdir()
        reports[refusal] = _execute(directory, simulator, reader, crypto, cases,
                                     pio.refusal(sender, refusal), refusal=refusal)
    for name, service, reg in (("root", reader, 10), ("target", reader, 11), ("path", reader, 13),
                               ("objects", reader, 14), ("reader-frame", reader, 0),
                               ("hash-input", crypto, 10), ("hash-frame", crypto, 0),
                               ("sender-frame", sender.program, 0), ("sender-root", sender.program, 10)):
        base = _READER if service is reader else _CRYPTO if service is crypto else _PIO
        entry = crypto.symbols["vos_sha256"][1] if service is crypto else base
        saved = _data_capability(base, len(service.text), 10) + entry - base
        instruction = f"sb x0, 0(c{reg})" if reg else "cspecialrw c9, mtdc, cnull"
        tval = (reg << 5) | 19 if reg else (61 << 5) | 24
        if name == "sender-root":
            instruction = f"sb x0, -{paths.WITNESS}(c10)"
            tval = (reg << 5) | 1
        word = storage_resident_join._assemble(f".text\n_start:\n {instruction}\n", entry).text[:4]
        offset = entry - base
        altered = replace(service, text=service.text[:offset] + word + service.text[offset + 4:])
        directory = work / name
        directory.mkdir()
        result = _execute(directory, simulator, altered if service is reader else reader,
                          altered if service is crypto else crypto, cases,
                          replace(sender, program=altered) if service is sender.program else sender, (saved, tval))
        reports[name] = dict(result, instruction=instruction, entry=entry, mtval=tval)
    return reports


def _inputs(root: Path) -> dict[str, str]:
    helpers = python_dependencies.sources(root, ("tools/vos/storage_integrity_target.py",))
    names = [*paths.SOURCES, _SOURCE, _IMPORT, *assembly_sources.INPUTS, PLACEMENT, PROFILE,
             compiler_provenance.Q39_LOCK, "tools/vos/cli/boot.py", *helpers]
    return {p.relative_to(root).as_posix(): receipts.digest(p) for p in [
        *(root / name for name in names), *(p for folder in paths.INCLUDES for p in (root / folder).glob("*.h"))
    ]}


def run(root: Path, lane: Path, build: Path, compiler: Path, output: str,
        build_source: Path | None = None) -> dict[str, Any]:
    destination = fixed_composition.store_path(root, output)
    if destination.exists():
        raise ValueError("reader probe requires fresh output")
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"
    bound = _inputs(root)
    lock = compiler_provenance.q39_lock(root)
    producer = compiler_provenance.read(compiler, lock)
    if producer[0]["compiler_sha256"] != compiler_provenance.Q39_COMPILER_SHA256:
        raise ValueError("reader probe requires the retained Q39 compiler")
    with tempfile.TemporaryDirectory(prefix="integrity-", dir=lane) as temporary:
        work = Path(temporary)
        reader, crypto = _compile(root, work, compiler)
        cases, recovered, native = paths.publish(root, work, reader.text, (root / PROFILE).read_bytes())
        sender = pio.build(root / PROFILE, _PIO, cases)
        replay = pio.build(root / PROFILE, _PIO, recovered)
        if replay.program.text != sender.program.text or replay.profile == sender.profile:
            raise ValueError("recovery needs the same sender and distinct reply sectors")
        shared_simulator.read(root, simulator, receipt, build_source)
        sim, build_hash = receipts.digest(simulator), receipts.digest(receipt)
        controls = _controls(work, simulator, reader, crypto, cases, sender)
        report = _execute(work, simulator, reader, crypto, cases, sender)
        if any(controls[name]["elf_sha256"] != report["elf_sha256"] for name in ("geometry", "timeout")):
            raise ValueError("transport refusal changed the integrity executable")
        recovery = work / "recovery"
        recovery.mkdir()
        report["recovery"] = _execute(recovery, simulator, reader, crypto, recovered, replay)
        if (_inputs(root) != bound or
                compiler_provenance.read(compiler, lock) != producer or
                receipts.digest(simulator) != sim or receipts.digest(receipt) != build_hash):
            raise ValueError("integrity probe inputs changed")
    report.update(scope="isolated PIO sender, purecap reader and SHA-256 over reopened native replies",
                  sender_sha256=receipts.digest_bytes(sender.program.text),
                  sector_bytes=pio.SECTOR, device_base=sender.device, target_typed_decryption=False,
                  native=native, inputs=bound, compiler=producer[0], simulator_sha256=sim,
                  build_receipt_sha256=build_hash, controls=controls, reader_sha256=receipts.digest_bytes(reader.text),
                  crypto_sha256=receipts.digest_bytes(crypto.text), production_admission=False)
    destination.mkdir(parents=True)
    path = destination / "report.json"
    with atomic_path(path) as pending:
        pending.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"report": output, "report_sha256": receipts.digest(path), "cases": len(cases),
            "retired": report["retired"], "recovery_cases": len(recovered),
            "recovery_retired": report["recovery"]["retired"]}
