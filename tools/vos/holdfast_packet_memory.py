# SPDX-License-Identifier: Apache-2.0
"""Recover ordered arena accesses from the compiler-backed first-slice Sail run."""

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from vos import (
    asm,
    boot,
    compiler_diff,
    composition_packet,
    dialect,
    image,
    package_artifacts,
    trace,
)
from vos import holdfast_packet_caller as caller
from vos.holdfast_native_execution import PACKET_CASES
from vos.receipts import digest_bytes

type Access = tuple[str, int, int]
type Registers = dict[int, tuple[int, int]]
_ARENA_SIZE: Final = 136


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
    return {"elf": elf, "stdout": stdout, "observations": digest_bytes(raw)}


def _image(raw: bytes, entry: int) -> tuple[image.ExecutableImage, int]:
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
    return executable, base


def _byte(step: caller._Step, fields: list[str], registers: Registers, arena: int) -> Access:
    kind, address, width, tag, raw = fields
    if width != "1" or tag != "0" or len(raw) != 2:
        raise ValueError("expected an untagged first-slice arena byte")
    mnemonic = "lbu" if kind == "R" else "sb"
    row = dialect.TABLE[mnemonic]
    reg, displacement, base = (composition_packet._decode_slot(step.word, slot) for slot in row.slots)
    valid, bits = registers.get(base, (0, 0))
    at, value = int(address, 16), int(raw, 16)
    if valid != 1 or bits % caller._ADDRESS_LIMIT + displacement != at:
        raise ValueError("first-slice arena byte address disagrees with its tagged base")
    effects = [" ".join(fields)]
    if kind == "R":
        effects.append(caller._write(reg, value))
    elif reg not in registers or registers[reg][1] & 255 != value:
        raise ValueError("first-slice store disagrees with its source byte")
    step.check(step.pc, mnemonic, [reg, displacement, base], effects, "first-slice arena instruction or effects differ")
    return kind, at - arena, value


def _accesses(records: list[str], observed: Mapping[str, Any], stack: int) -> dict[str, list[Access]]:
    # In this harness the arena occupies the high end of the caller's stack.
    cap = caller._data_capability(stack, compiler_diff.STACK_BYTES, caller._STACK) - stack
    arena = stack + compiler_diff.STACK_BYTES - _ARENA_SIZE
    registers: Registers = {0: (0, 0)}
    result: dict[str, list[Access]] = {}
    previous: caller._Step | None = None
    resume: int | None = None
    frame = link = 0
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
            result[call["case"]] = events
        elif pc == resume:
            if previous is None or registers.get(1) != (1, link) or registers.get(2) != (1, frame):
                raise ValueError("first-slice return failed to restore link and stack")
            previous.check(previous.pc, "cjalr", [0, 1, 0], None, "first-slice return bypassed its sentry")
            resume = None
        for effect in effects:
            fields = effect.split()
            if fields[0] == "X":
                registers[int(fields[1])] = int(fields[2]), int(fields[3], 16)
            elif resume is not None and fields[0] in ("R", "W"):
                start, width = int(fields[1], 16), int(fields[2])
                if width not in (1, 2, 4, 8):
                    raise ValueError("invalid first-slice access width")
                if start < arena + _ARENA_SIZE and start + width > arena:
                    events.append(_byte(step, fields, registers, arena))
        previous = step
    if resume is not None or tuple(result) != PACKET_CASES:
        raise ValueError("incomplete first-slice packet calls")
    return result


def verify(directory: Path, receipt: Mapping[str, Any]) -> dict[str, list[Access]]:
    """Extract the per-call backing byte trace after checking the passing image and process."""
    expected = identities(receipt)
    elf = (directory / "first_slice.elf").read_bytes()
    if digest_bytes(elf) != expected["elf"]:
        raise ValueError("first-slice ELF digest differs")
    observed = receipt["target_entry_observations"]["first_slice"]
    executable, stack = _image(elf, observed["entry_pc"])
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
    return _accesses(records, observed, stack)
