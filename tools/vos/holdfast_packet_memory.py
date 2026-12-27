# SPDX-License-Identifier: Apache-2.0
"""Recover ordered arena accesses and result stores from the compiler-backed first-slice Sail run."""

import json
import re
import struct
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from vos import (
    asm,
    boot,
    compiler_diff,
    composition_packet,
    dialect,
    holdfast_handoff_census,
    image,
    package_artifacts,
    trace,
)
from vos import holdfast_packet_caller as caller
from vos.holdfast_native_execution import PACKET_CASES
from vos.receipts import digest_bytes

type Access = tuple[str, int, int]
type Registers = dict[int, tuple[int, int]]
type PacketTrace = tuple[dict[str, list[Access]], dict[str, int]]
_ARENA_SIZE: Final = 136
# The scenario projection in binding_entry_scenarios omits target locations.
# Each input, destination before and after the call, and returned field is fixed.
_ENTRY_SCENARIOS: Final = "c7e2f669b44075882dc6f9e6d38e9b4b69ba7389ab4660bca72f93facb2a177a"


def _process(receipt: Mapping[str, Any]) -> Mapping[str, Any]:
    program, = (item for item in receipt["compcert_sail"]["programs"] if item["name"] == "first_slice")
    _, _, _, simulator = program["processes"]
    return simulator


def identities(receipt: Mapping[str, Any]) -> dict[str, str]:
    """Bind the executable, simulator stdout and complete calls across portable exports."""
    observation = receipt["target_entry_observations"]["first_slice"]
    calls = observation["calls"]
    if (observation["scope"] != "compiled-development-scalar-descriptor"
            or tuple(row["case"] for row in calls) != PACKET_CASES
            or any(row["mismatches"] != [] or type(row["resume_pc"]) is not int for row in calls)):
        raise ValueError("first-slice packet call inventory differs")
    process = _process(receipt)
    stem = f"{receipt['directory']}/first_slice"
    files = receipt["execution_inputs"]["files"]
    artifacts = receipt["artifacts_sha256"]
    command = [
        files["simulator"]["path"], "--config", files["profile"]["path"], "--trace-commit",
        "--inst-limit", str(compiler_diff.INST_LIMIT), "--terminal-log", stem + ".term", stem + ".elf",
    ]
    if (process["command"] != command or process.get("cwd") is not None
            or type(process["returncode"]) is not int or process["returncode"] != 0
            or process["log"] != stem + ".sail.log" or process["log_sha256"] != artifacts[process["log"]]):
        raise ValueError("first-slice Sail process differs")
    elf, stdout = artifacts[stem + ".elf"], process["stdout_sha256"]
    for digest in (elf, stdout, process["stderr_sha256"], process["log_sha256"]):
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("invalid first-slice Sail digest")
    raw = json.dumps(observation, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    result: dict[str, str] = {"elf": elf, "stdout": stdout, "observations": digest_bytes(raw)}
    if holdfast_handoff_census.requires_rejections(receipt["producer_revision"]):
        fields = ("case", "before", "input", "after", "error", "copied", "view")
        projection = [{key: row[key] for key in fields} for row in calls]
        scenarios = json.dumps(projection, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        if digest_bytes(scenarios) != _ENTRY_SCENARIOS:
            raise ValueError("first-slice calls differ from the reviewed packet result scenarios")
        result["entry_scenarios"] = _ENTRY_SCENARIOS
    return result


def _image(raw: bytes, entry: int) -> tuple[image.ExecutableImage, int, int]:
    elf = image.read_fixed_loads(raw)
    if elf.entry != asm.TEXT_BASE or [(s.address, s.flags) for s in elf.segments] != [
        (asm.TEXT_BASE, image.PF_R | image.PF_X), (asm.DATA_BASE, image.PF_R | image.PF_W),
    ]:
        raise ValueError("unexpected first-slice ELF layout")
    executable = image.ExecutableImage(((asm.TEXT_BASE, elf.segments[0].data),))
    sections, _, symbols = package_artifacts._elf_symbols(raw)

    def symbol(name: bytes, segment: image.LoadSegment) -> int:
        (index, value), = ((i, pc) for label, _, i, pc in symbols if label == name)
        if not 0 < index < len(sections) or sections[index][3] != segment.address:
            raise ValueError(f"misplaced first-slice symbol {name!r}")
        return value

    text, data = elf.segments
    base = symbol(b"__holdfast_stack", data)
    top = symbol(b"__holdfast_stack_top", data)
    if (type(entry) is not int or symbol(b"PrepareAndValidatePacket", text) != entry or executable.word(entry) is None
            or symbol(b"tohost", data) != asm.DATA_BASE or top - base != compiler_diff.STACK_BYTES
            or base < asm.DATA_BASE + 8 or top > asm.DATA_BASE + len(data.data)):
        raise ValueError("first-slice entry or stack differs from the ELF")
    checksum = symbol(b"ComputePacketChecksum", text)
    if checksum == entry or executable.word(checksum) is None:
        raise ValueError("invalid first-slice checksum entry")
    return executable, base, checksum


def _scalar(step: caller._Step, fields: list[str], registers: Registers, mnemonic: str) -> None:
    kind, address, size, _, raw = fields
    row = dialect.TABLE[mnemonic]
    reg, displacement, base = (composition_packet._decode_slot(step.word, slot) for slot in row.slots)
    valid, bits = registers.get(base, (0, 0))
    at, value = int(address, 16), int(raw, 16)
    if valid != 1 or bits % caller._ADDRESS_LIMIT + displacement != at:
        raise ValueError("first-slice scalar address disagrees with its tagged base")
    effects = [" ".join(fields)]
    if kind == "R":
        effects.append(caller._write(reg, value))
    elif reg not in registers or registers[reg][1] % (1 << (8 * int(size))) != value:
        raise ValueError("first-slice store disagrees with its source bytes")
    step.check(step.pc, mnemonic, [reg, displacement, base], effects, "first-slice scalar instruction or effects differ")


def _byte(step: caller._Step, fields: list[str], registers: Registers, arena: int) -> Access:
    kind, address, width, tag, raw = fields
    if width != "1" or tag != "0" or len(raw) != 2:
        raise ValueError("expected an untagged first-slice arena byte")
    _scalar(step, fields, registers, "lbu" if kind == "R" else "sb")
    return kind, int(address, 16) - arena, int(raw, 16)


@dataclass(frozen=True)
class _Checksum:
    packet: bytes
    arena: int
    descriptor: int

    def enter(self, registers: Registers, events: list[Access]) -> None:
        length = self.packet[1]
        if (registers.get(10) != (1, self.arena) or registers.get(11) != (1, self.descriptor)
                or registers.get(12) != (0, length) or registers.get(13) != (0, length)):
            raise ValueError("first-slice checksum arguments differ")
        prefix: list[Access] = [("W", 64 + i, 0) for i in range(8)]
        prefix.extend(("R", 128 + i, byte) for i, byte in enumerate(self.packet[:4]))
        if events != prefix:
            raise ValueError("checksum call must follow the scrub and header reads")

    def finish(self, registers: Registers, events: list[Access]) -> int:
        length = self.packet[1]
        payload = self.packet[4:4 + length]
        if events[12:] != [("R", 132 + i, byte) for i, byte in enumerate(payload)]:
            raise ValueError("checksum helper payload reads differ")
        result = 0x5A ^ length
        for byte in payload:
            result ^= byte
        if registers.get(10) != (0, result):
            raise ValueError("checksum helper returned the wrong byte")
        return result


def _expected_checksum(call: Mapping[str, Any], arena: int, frame: int, registers: Registers) -> _Checksum | None:
    packet = bytes.fromhex(call["input"])
    if (call["case"] == "overlap" or len(bytes.fromhex(call["before"])) < 8 or len(packet) < 4
            or packet[0] != 0x56 or packet[3] != 1 or packet[1] > 4 or len(packet) < 4 + packet[1]):
        return None
    # The fourth validator argument is the second helper argument. The
    # development harness gives both the caller's stack authority.
    tag, descriptor = registers.get(13, (0, 0))
    if tag != 1 or not frame <= descriptor <= arena - 40 or descriptor % 8:
        raise ValueError("invalid first-slice packet descriptor")
    return _Checksum(packet, arena, descriptor)


@dataclass
class _Publication:
    """Match both descriptors and the exact stores up to the caller's first resumed instruction."""

    fields: dict[tuple[int, int], int]
    stores: list[tuple[int, int, int]]
    pending: deque[int | None]

    @classmethod
    def begin(cls, call: Mapping[str, Any], registers: Registers, frame: int, arena: int,
              memory: Mapping[int, int]) -> _Publication:
        addresses = []
        for reg in (11, 12, 13):
            tag, cap = registers.get(reg, (0, 0))
            if tag != 1 or cap % 8 or not frame <= cap < arena:
                raise ValueError("invalid first-slice scalar argument")
            addresses.append(cap % caller._ADDRESS_LIMIT)
        result, destination, packet = addresses
        end = frame % caller._ADDRESS_LIMIT
        for base, size in sorted(((result, 56), (destination, 40), (packet, 40))):
            if base < end or base + size > arena % caller._ADDRESS_LIMIT:
                raise ValueError("first-slice scalar objects overlap or leave the caller frame")
            end = base + size
        return cls.for_objects(call, memory, arena % caller._ADDRESS_LIMIT, result, destination, packet)

    @classmethod
    def for_objects(cls, call: Mapping[str, Any], memory: Mapping[int, int],
                    arena: int, result: int, destination: int, packet: int) -> _Publication:
        """Use the same ordered effects for either caller's checked object layout."""
        def require_bytes(at: int, data: bytes) -> None:
            if any(memory.get(at + i) != byte for i, byte in enumerate(data)):
                raise ValueError("first-slice scalar argument or backing differs from the caller's stores")

        fields: dict[tuple[int, int], int] = {}
        before, source = bytes.fromhex(call["before"]), bytes.fromhex(call["input"])
        offset = 68 if call["case"] == "overlap" else 128
        for base, cursor, data in ((destination, 64, before), (packet, offset, source)):
            require_bytes(arena + cursor, data)
            require_bytes(base, struct.pack("<QQQIII", cursor, cursor, len(data), 1, 1, 1))
            for i, value in enumerate((cursor, cursor, len(data))):
                fields[base + i * 8, 8] = value
            for i in (24, 28, 32):
                fields[base + i, 4] = 1

        error, copied = call["error"], call["copied"]
        ok = int(error == 0)
        view = call["view"]
        stores = [
            (result, 4, ok), (result + 4, 4, error), (result + 8, 8, copied),
            (result + 16, 8, view["cursor"]), (result + 24, 8, view["base"]), (result + 32, 8, view["length"]),
            (result + 40, 4, view["tag"]), (result + 44, 4, view["perm_read"]),
        ]
        # The successful helper first copies the destination's write bit.
        # Only the subsequent store makes the returned view read-only.
        if ok:
            stores.append((result + 48, 4, 1))
        stores.append((result + 48, 4, view["perm_write"]))
        # Each None marks one separately checked arena byte. The frozen
        # caller always places the destination before the packet.
        d, p, out = destination, packet, result
        pending: deque[int | None] = deque((d + 16, p + 16))
        if len(source) >= 4:
            pending.extend([d + 16, p + 16, d + 8, p + 8, d + 16, p + 8, d + 8])
        if error != 1:  # FramingShort returns before the scrub.
            pending.extend([d, None] * 8 + [p, None] * 4)
        if ok or error == 4:  # The checksum helper reads the payload.
            pending.extend([p + 16, d + 16])
            pending.extend([p, None] * source[1])
        if ok:
            pending.extend([d, None] * 4)
            for desc in (d, p):
                pending.extend(desc + i for i in (0, 8, 24, 28, 32))
            pending.extend([None, None] * copied)
        pending.extend([out, out + 4, out + 8, d, out + 16, d + 8, out + 24])
        if ok:
            pending.extend([out + 32, d + 24, out + 40, d + 28, out + 44, d + 32, out + 48, out + 48])
        else:
            pending.extend([d + 16, out + 32, out + 40, out + 44, out + 48])
        return cls(fields, stores, pending)

    def expect(self, address: int | None) -> None:
        if not self.pending or self.pending[0] != address:
            raise ValueError("first-slice descriptor, arena or result access out of order")
        self.pending.popleft()

    def access(self, step: caller._Step, fields: list[str], registers: Registers) -> None:
        kind, address, size, tag, raw = fields
        at, width, value = int(address, 16), int(size), int(raw, 16)
        if tag != "0" or len(raw) != 2 * width:
            raise ValueError("first-slice scalar argument access has a tag or incorrect width")
        if kind == "W":
            if not self.stores or self.stores[0] != (at, width, value):
                raise ValueError("first-slice result store or descriptor preservation differs")
            mnemonic = "sw" if width == 4 else "sd"
        else:
            if self.fields.get((at, width)) != value:
                raise ValueError("first-slice read outside initialized descriptor fields")
            mnemonic = "lw" if width == 4 else "ld"
        _scalar(step, fields, registers, mnemonic)
        self.expect(at)
        if kind == "W":
            self.stores.pop(0)

    def finish(self) -> None:
        if self.stores or self.pending:
            raise ValueError("incomplete first-slice result stores")


def _accesses(records: list[str], observed: Mapping[str, Any], stack: int, checksum_pc: int, *,
              check_results: bool) -> PacketTrace:
    # In this harness the arena occupies the high end of the caller's stack.
    cap = caller._data_capability(stack, compiler_diff.STACK_BYTES, caller._STACK) - stack
    arena = stack + compiler_diff.STACK_BYTES - _ARENA_SIZE
    registers: Registers = {0: (0, 0)}
    result: dict[str, list[Access]] = {}
    previous: caller._Step | None = None
    resume: int | None = None
    frame = link = 0
    checksum: _Checksum | None = None
    continuation: int | None = None
    checksum_frame: tuple[int, int] | None = None
    memory: dict[int, int] = {}
    publication: _Publication | None = None
    checksums: dict[str, int] = {}
    case = ""
    events: list[Access] = []
    for instruction, *effects in trace.instruction_groups(records):
        _, pc_hex, word_hex = instruction.split()
        pc = int(pc_hex, 16)
        step = caller._Step(pc, int(word_hex, 16), effects)
        if pc == observed["entry_pc"]:
            if resume is not None or previous is None or len(result) >= len(PACKET_CASES):
                raise ValueError("unexpected first-slice packet entry")
            resume = previous.pc + 4
            call = observed["calls"][len(result)]
            link = caller._DEVELOPMENT_PCC | caller._BACKWARD | resume
            previous.check(previous.pc, "cjal", [1, pc], caller._write(1, link, tagged=True), "first-slice call differs")
            tag, frame = registers.get(2, (0, 0))
            if (call["resume_pc"] != resume or registers.get(10) != (1, cap + arena)
                    or tag != 1 or not cap + stack <= frame < cap + arena or frame % 16):
                raise ValueError("first-slice resume PC, stack or tagged arena differs")
            events = []
            case = call["case"]
            result[case] = events
            checksum = _expected_checksum(call, cap + arena, frame, registers)
            if check_results:
                publication = _Publication.begin(call, registers, frame, cap + arena, memory)
        elif pc == checksum_pc:
            if checksum is None or previous is None or continuation is not None:
                raise ValueError("unexpected first-slice checksum call")
            continuation = previous.pc + 4
            saved = caller._DEVELOPMENT_PCC | caller._BACKWARD | continuation
            previous.check(previous.pc, "cjal", [1, pc], caller._write(1, saved, tagged=True), "checksum call differs")
            checksum_frame = registers.get(2)
            if (checksum_frame is None or checksum_frame[0] != 1 or checksum_frame[1] % 16
                    or not cap + stack <= checksum_frame[1] <= frame):
                raise ValueError("invalid checksum stack")
            checksum.enter(registers, events)
        elif pc == continuation:
            if (checksum is None or previous is None or registers.get(2) != checksum_frame
                    or registers.get(1) != (1, caller._DEVELOPMENT_PCC | caller._BACKWARD | pc)):
                raise ValueError("checksum helper failed to restore link and stack")
            previous.check(previous.pc, "cjalr", [0, 1, 0], None, "checksum return bypassed its sentry")
            checksums[case] = checksum.finish(registers, events)
            checksum = None
            continuation = None
        elif pc == resume:
            if publication is not None:
                publication.finish()
            publication = None
            if checksum is not None:
                raise ValueError("missing or incomplete checksum call")
            if previous is None or registers.get(1) != (1, link) or registers.get(2) != (1, frame):
                raise ValueError("first-slice return failed to restore link and stack")
            previous.check(previous.pc, "cjalr", [0, 1, 0], None, "first-slice return bypassed its sentry")
            resume = None
        for effect in effects:
            fields = effect.split()
            if fields[0] == "X":
                registers[int(fields[1])] = int(fields[2]), int(fields[3], 16)
            elif fields[0] in ("R", "W") and (check_results or resume is not None):
                start, width = int(fields[1], 16), int(fields[2])
                if width not in (1, 2, 4, 8):
                    raise ValueError("invalid first-slice access width")
                if check_results and fields[0] == "W":
                    data = bytes.fromhex(fields[4])[::-1]
                    if len(data) != width:
                        raise ValueError("invalid first-slice store width")
                    for at, byte in enumerate(data, start):
                        if fields[3] == "0":
                            memory[at] = byte
                        else:
                            memory.pop(at, None)
                if resume is None:
                    continue
                if start < arena + _ARENA_SIZE and start + width > arena:
                    if publication is not None:
                        publication.expect(None)
                    events.append(_byte(step, fields, registers, arena))
                elif publication is not None and not stack <= start < start + width <= frame % caller._ADDRESS_LIMIT:
                    publication.access(step, fields, registers)
        previous = step
    if resume is not None or tuple(result) != PACKET_CASES:
        raise ValueError("incomplete first-slice packet calls")
    return result, checksums


def verify(directory: Path, receipt: Mapping[str, Any]) -> PacketTrace:
    """Check the passing image, byte trace and nested checksum calls."""
    expected = identities(receipt)
    elf = (directory / "first_slice.elf").read_bytes()
    if digest_bytes(elf) != expected["elf"]:
        raise ValueError("first-slice ELF digest differs")
    observed = receipt["target_entry_observations"]["first_slice"]
    executable, stack, checksum_pc = _image(elf, observed["entry_pc"])
    process = _process(receipt)
    raw = (directory / "first_slice.sail.log").read_bytes()
    split, tail = process["stdout_bytes"], process["stderr_bytes"]
    if (type(split) is not int or type(tail) is not int or min(split, tail) < 0 or split + tail != len(raw)
            or digest_bytes(raw) != process["log_sha256"] or digest_bytes(raw[:split]) != expected["stdout"]
            or digest_bytes(raw[split:]) != process["stderr_sha256"]):
        raise ValueError("first-slice simulator stream binding differs")
    diagnostics = raw[split:].decode("utf-8").splitlines()
    if trace.normalize_commit(diagnostics) or any(line.startswith(("SUCCESS", "FAILURE")) for line in diagnostics):
        raise ValueError("first-slice simulator effects or verdict on stderr")
    lines = raw[:split].decode("utf-8").splitlines()
    run = boot.project(lines, {}, asm.DATA_BASE, image_word=executable.word, strict_trace=True)
    records = trace.normalize_commit(lines)
    target = receipt["compcert_sail"]
    if (run.trace_finding is not None or run.instruction_findings or run.verdict != "SUCCESS"
            or run.htif_exit != 0 or "TRAP" in run.events or target["sail_verdict"] != "pass"
            or not records or not records[0].startswith(f"I {asm.TEXT_BASE:016X} ")
            or type(target["sail_records"]) is not int or run.records != target["sail_records"]
            or run.trace_digest != target["sail_trace_digest"]):
        raise ValueError("first-slice requires an image-bound passing Sail trace")
    return _accesses(records, observed, stack, checksum_pc, check_results="entry_scenarios" in expected)
