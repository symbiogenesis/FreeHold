# SPDX-License-Identifier: Apache-2.0
"""Join the protected packet histories to the caller, first slice, Sail and proof inputs."""

import json
import struct
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final

from vos import (
    asm,
    boot,
    compiler_diff,
    dialect,
    holdfast_handoff_census,
    holdfast_native_execution,
    holdfast_packet_entry,
    holdfast_packet_loans,
    holdfast_packet_stack,
    holdfast_packet_switch,
    image,
    package_artifacts,
    trace,
)
from vos import composition_packet as packet
from vos import holdfast_packet_caller as caller
from vos import holdfast_packet_execution as execution
from vos import holdfast_packet_memory as memory
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from pathlib import Path

type Record = Mapping[str, Any]

ALL_CASES: Final = (*holdfast_native_execution.PACKET_CASES, "truncated")
_SCOPE: Final = "compiled-development-protected-packet-histories"
_OUTCOMES: Final = ("Accepted", "FramingShort", "BadMagicOrFlags", "LengthOutOfBounds", "ChecksumRejected")
_RESUME: Final = "__holdfast_packet_caller_resume"
_LIMIT: Final = execution.INSTRUCTION_LIMIT
_DISPATCH_BOUND: Final = 74
_LOCAL: Final = [
    "ComputePacketChecksum", "CopyPacketToDst", packet.BODY_ENTRY_SYMBOL, packet.RAW_ENTRY_SYMBOL,
    "holdfast_span_copy_prefix", "holdfast_span_disjoint", "holdfast_span_fill", "holdfast_span_invalidate",
    "holdfast_span_read", "holdfast_span_slice", "holdfast_span_write",
]
# Live verification reassembles the development images and checks ELF visibility.
# Bind the offline review to those exact assembly, ELF and simulator stdout bytes.
_SUBJECTS: Final = "4206467e12d3d060933b19b486ec818ae6a71c3a3e2b1dd1ff706c1ead62f3fb"
_OBSERVED: Final = "7e70aa0829bdf930693521f5db0f2980cccf32d8ff755fd7cbec8bef30260175"
_COMPONENT: Final = "6d6c6600957a802e5c9e5a543bd91badb0c90fb9f61d0ca5dce8ed3edff19609"


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _match(actual: object, expected: object, label: str) -> None:
    if _canonical(actual) != _canonical(expected):
        raise ValueError(f"protected packet history {label} differs")


def _image(directory: Path, name: str, case: Record, component: bytes) -> image.ExecutableImage:
    stream = holdfast_packet_entry._read_bound(directory / f"{name}.s", case["assembly_sha256"])
    if not stream.endswith(component):
        raise ValueError(f"{name} history assembly does not include the localized compiler stream")
    raw = holdfast_packet_entry._read_bound(directory / f"{name}.elf", case["elf_sha256"])
    loaded = image.read_fixed_loads(raw)
    sections, labels, start = asm.Assembler(compiler_diff.compose(stream.decode("utf-8")), name).assemble()
    text, data = loaded.segments
    if (loaded.entry != start or start != asm.TEXT_BASE or text.address != start or data.address != asm.DATA_BASE
            or text.flags != image.PF_R | image.PF_X or data.flags != image.PF_R | image.PF_W
            or [(s.name, s.data) for s in sections] != [(".text", text.data), (".data", data.data)]):
        raise ValueError(f"{name} history ELF loads differ from FreeHold assembly")
    headers, _, symbols = package_artifacts._elf_symbols(raw)
    exported = [(label.decode(), pc) for label, info, _, pc in symbols if info >> 4]
    guard = case["guard_pc"]
    _match(sorted(exported), sorted([("_start", start), ("main", labels["main"][1]),
                                     (packet.CHECKED_ENTRY_SYMBOL, guard)]), f"{name} exports")
    for label in {*_LOCAL, *case["symbols"]}:
        segment = data if label == "tohost" else text
        address = labels[label][1]
        binding = image.STB_GLOBAL if label == packet.CHECKED_ENTRY_SYMBOL else 0
        entries = [(info >> 4, value) for key, info, index, value in symbols
                   if key == label.encode() and 0 < index < len(headers) and headers[index][3] == segment.address]
        _match(entries, [(binding, address)], f"{name} ELF symbol {label}")
        if label in case["symbols"]:
            _match(case["symbols"][label], address, f"{name} address {label}")
    profile = packet.verify_scalar_profile_words(text.data, start)
    _match(case["scalar_words"], profile["instruction_count"], f"{name} scalar profile")
    checked = packet._checked_code(text.data[guard - start:], labels, guard)
    _match(checked["rx_sha256"], _COMPONENT, f"{name} protected component")
    return image.ExecutableImage(((start, text.data),))


def _compiler(report: Record, directory: Path | None) -> bytes:
    # Both stages of the reviewed compiler emit empty logs.
    logs = holdfast_packet_entry.verify_compiler_process_logs(
        report, lambda name: b"" if directory is None else (directory / "compiler" / name).read_bytes(),
    )
    if any(logs.values()):
        raise ValueError("unexpected protected history compiler output")
    if directory is None:
        return b""
    for filename, key in (("packet_component.c", "component_sha256"),
                          ("compiler/packet_component.i", "preprocessed_sha256")):
        holdfast_packet_entry._read_bound(directory / filename, report[key])
    raw = holdfast_packet_entry._read_bound(directory / "compiler/packet_component.s",
                                           report["component_assembly_sha256"])
    lines = raw.splitlines(keepends=True)
    _match(sorted(line.split()[1].decode() for line in lines if line.startswith(b".globl ")),
           _LOCAL, "localized compiler exports")
    return b"".join(line for line in lines if not line.startswith(b".globl "))


def simulator_process(tools: Record, stem: str, stdout: bytes) -> dict[str, Any]:
    """Bind the exact simulator invocation, terminal diagnostic and trace streams."""
    stderr = f"using {stem}.term for terminal output.\n".encode()
    return {
        "command": [tools["simulator"]["path"], "--config", tools["configuration"]["path"],
                    "--trace-commit", "--inst-limit", str(_LIMIT), "--terminal-log", f"{stem}.term", f"{stem}.elf"],
        "log": f"{stem}.sail.log", "log_sha256": digest_bytes(stdout + stderr), "returncode": 0,
        "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
        "stdout_sha256": digest_bytes(stdout), "stderr_sha256": digest_bytes(stderr),
    }


def _records(report: Record, name: str, case: Record, raw: bytes,
             executable: image.ExecutableImage | None) -> list[str]:
    process = case["process"]
    split = process["stdout_bytes"]
    if type(split) is not int or not 0 < split <= len(raw):
        raise ValueError(f"{name} history simulator stream length differs")
    stem = f"{report['directory']}/{name}"
    _match(process, simulator_process(report["producers"], stem, raw[:split]), f"{name} simulator process")
    _match(raw[split:].decode(), f"using {stem}.term for terminal output.\n", f"{name} simulator stderr")
    lines = raw[:split].decode().splitlines()
    symbols = case["symbols"]
    _match(sorted(symbols), sorted([*holdfast_packet_entry._ENTRIES, packet.BOUND_CHECK_SYMBOL, "tohost"]),
           f"{name} symbols")
    _match(symbols["tohost"], asm.DATA_BASE, f"{name} HTIF")
    entries = {symbols[label]: role for label, role in holdfast_packet_entry._ENTRIES.items()}
    run = boot.project(lines, entries, asm.DATA_BASE, strict_trace=True,
                       image_word=None if executable is None else executable.word)
    branch = "refusal" if name == "truncated" else "body"
    if (run.trace_finding is not None or run.instruction_findings or run.verdict != "SUCCESS" or run.htif_exit != 0
            or not 0 < run.retired <= _LIMIT or case["normalized_trace_digest"] != run.trace_digest):
        raise ValueError(f"{name} invalid protected history trace")
    _match(run.events, ["ENTER guard", f"ENTER {branch}", "ENTER resume", "HTIF 0 8 0000000000000001", "EXIT 0"],
           f"{name} guard, return or exit")
    return trace.normalize_commit(lines)


_MASK: Final = (1 << 64) - 1
_ROOT: Final = holdfast_packet_stack.DATA_ROOT
_WIDTH: Final = {"lbu": 1, "lw": 4, "ld": 8, "lc": 8, "sb": 1, "sw": 4, "sd": 8, "sc": 8}


def _signed_word(value: int) -> int:
    return (value + (1 << 31)) % (1 << 32) - (1 << 31)


class _Execution:
    """Execute only the packet harness profile, starting with its tagged data and code roots."""

    def __init__(self) -> None:
        self.pc = asm.TEXT_BASE
        self.registers: memory.Registers = {0: (0, 0), 1: (1, _ROOT << 59)}
        self.data: dict[int, int] = {}
        self.tags: set[int] = set()
        # This harness only requests exactly representable objects. Index their bounds by
        # packed metadata and refuse aliases that would require general capability decoding.
        self.bounds = {(_ROOT << 59) // caller._ADDRESS_LIMIT: (0, caller._ADDRESS_LIMIT)}

    def _number(self, reg: int) -> int:
        tag, value = self.registers[reg]
        if tag:
            raise ValueError("packet arithmetic used a capability")
        return value

    def _tagged(self, reg: int) -> int:
        tag, value = self.registers[reg]
        if not tag:
            raise ValueError("packet instruction lacks a tagged operand")
        return value

    def _transfer(self, op: str, reg: int, offset: int, base: int) -> list[str]:
        width = _WIDTH[op]
        cap = self._tagged(base)
        meta, cursor = divmod(cap, caller._ADDRESS_LIMIT)
        address = cursor + offset
        lo, hi = self.bounds[meta]
        store = op.startswith("s")
        if (address % width or not lo <= address < address + width <= hi or (store and cap >> 59 == 1)
                or (op in {"lc", "sc"} and cap >> 59 != caller._STACK)):
            raise ValueError("packet replay transfer outside authority")
        if store:
            value = self._tagged(reg) if op == "sc" else self._number(reg) % (1 << (width * 8))
            self.tags.discard(address & ~7)
            if op == "sc":
                self.tags.add(address)
            self.data.update(enumerate(value.to_bytes(width, "little"), address))
        else:
            value = int.from_bytes(bytes(self.data[address + i] for i in range(width)), "little")
        tag = int(op in {"lc", "sc"} and address in self.tags)
        event = f"{'W' if store else 'R'} {address:016X} {width} {tag} {value:0{width * 2}X}"
        if store:
            return [event]
        return [event, *self._set(reg, tag, _signed_word(value) if op == "lw" else value)]

    def _set(self, reg: int, tag: int, value: int) -> list[str]:
        if not reg:
            return []
        self.registers[reg] = tag, value & _MASK
        return [caller._write(reg, value & _MASK, tagged=bool(tag))]

    def _capability(self, op: str, reg: int, src: int, arg: int) -> list[str]:
        if op == "cgettag":
            return self._set(reg, 0, self.registers[src][0])
        bits = self._tagged(src)
        meta, cursor = divmod(bits, caller._ADDRESS_LIMIT)
        if bits - cursor in {caller._DEVELOPMENT_PCC | caller._FORWARD, caller._DEVELOPMENT_PCC | caller._BACKWARD}:
            if op != "cgetsealed":
                raise ValueError("packet guard inspected a hidden sentry field")
            return self._set(reg, 0, 1)
        if op == "csealentry":
            if meta * caller._ADDRESS_LIMIT != caller._DEVELOPMENT_PCC:
                raise ValueError("unexpected packet sentry authority")
            return self._set(reg, 1, bits | caller._FORWARD)
        if op in {"cincoffset", "cincoffsetimm", "csetaddr"}:
            delta = arg if op == "cincoffsetimm" else self._number(arg)
            address = delta if op == "csetaddr" else (cursor + delta) & _MASK
            if not 0 <= address < caller._ADDRESS_LIMIT:
                raise ValueError("packet cursor overflow")
            return self._set(reg, 1, bits - cursor + address)
        lo, hi = self.bounds[meta]
        rights = bits >> 59
        if op.startswith("cget"):
            getters = {"cgetbase": lo, "cgetlen": hi - lo, "cgetaddr": cursor,
                       "cgetsealed": 0, "cgetperm": {1: 2, 2: 6}[rights]}
            return self._set(reg, 0, getters[op])
        if op == "csetbounds":
            length = self._number(arg)
            if not lo <= cursor < cursor + length <= hi:
                raise ValueError("packet bounds exceed parent")
            lo, hi = cursor, cursor + length
            derived = caller._data_capability(cursor, length, rights)
        elif op == "candperm":
            narrowed = {(_ROOT, 0xFFE): caller._STACK, (caller._STACK, 6): 2, (caller._STACK, 2): 1, (2, 2): 1}
            derived = (narrowed[rights, self._number(arg)] << 59) | (bits % (1 << 59))
        else:
            raise ValueError(f"unsupported packet capability instruction {op}")
        if self.bounds.setdefault(derived // caller._ADDRESS_LIMIT, (lo, hi)) != (lo, hi):
            raise ValueError("ambiguous packed packet authority")
        return self._set(reg, 1, derived)

    def step(self, op: str, args: list[int]) -> list[str]:
        here = self.pc
        self.pc += 4
        rd, src = args[:2]
        arg = args[2] if len(args) == 3 else 0
        if op in _WIDTH:
            return self._transfer(op, rd, src, arg)
        if op.startswith("b"):
            left, right = self._number(rd), self._number(src)
            if {"beq": left == right, "bne": left != right, "bltu": left < right, "bgeu": left >= right}[op]:
                self.pc = here + arg
            return []
        if op in {"cjal", "cjalr"}:
            link = caller._DEVELOPMENT_PCC | caller._BACKWARD | self.pc
            if op == "cjal":
                self.pc = here + src
            else:
                target = self._tagged(src)
                expected = caller._DEVELOPMENT_PCC | (caller._FORWARD if rd else caller._BACKWARD)
                if arg or target - target % caller._ADDRESS_LIMIT != expected:
                    raise ValueError("packet transfer through wrong sentry")
                self.pc = target % caller._ADDRESS_LIMIT
            return self._set(rd, 1, link)
        if op == "cspecialrw" and args == [0, 28, 9]:
            return [f"S 28 1 {self._tagged(arg):016X}"]
        if op == "auipcc":
            return self._set(rd, 1, caller._DEVELOPMENT_PCC | (here + (src << 12)))
        if op == "cmove":
            return self._set(rd, *self.registers[src])
        if op.startswith("c"):
            return self._capability(op, rd, src, arg)
        if op == "lui":
            return self._set(rd, 0, _signed_word(src << 12))
        left = self._number(src)
        right = self._number(arg) if op in {"add", "sub", "sltu", "xor"} else arg
        match op:
            case "addi" | "add":
                value = left + right
            case "addiw":
                value = _signed_word(left + right)
            case "sub":
                value = left - right
            case "andi":
                value = left & right
            case "xor" | "xori":
                value = left ^ right
            case "sltu" | "sltiu":
                value = int(left < (right & _MASK))
            case "slli":
                value = left << right
            case "srli":
                value = left >> right
            case _:
                raise ValueError(f"unsupported packet arithmetic instruction {op}")
        return self._set(rd, 0, value)


def guard_authority(machine: _Execution, frame: int, *, missing: int | None = None) -> dict[str, Any]:
    """Count every data root at guard entry, including the stack and its ancestor."""
    extents = []
    base = frame
    for role, _, size, _ in packet._GUARD_SPECS:
        extents.append((role, base, base + size))
        base += size
    registers = {}
    for reg, (tag, bits) in sorted(machine.registers.items()):
        if not tag or bits >> 59 == caller._DEVELOPMENT_PCC >> 59:
            continue
        meta, cursor = divmod(bits, caller._ADDRESS_LIMIT)
        lo, hi = machine.bounds[meta]
        permissions = {1: 2, 2: 6, caller._STACK: 254, _ROOT: 255}[bits >> 59]
        registers[f"c{reg}"] = {
            "base": lo, "top": hi, "cursor": cursor, "permissions": permissions, "bits": f"{bits:016x}",
            "overlaps": [role for role, start, end in extents if start < hi and lo < end],
        }
    # The outer return sentry is the only tagged spill. A dormant data alias
    # in this slot or another granule would invalidate the switcher premise.
    spill = frame + 304
    sentry = caller._DEVELOPMENT_PCC | caller._BACKWARD | holdfast_packet_stack.OUTER_RETURN
    expected = ["c2", "c4", *(f"c{reg}" for _, reg, _, _ in packet._GUARD_SPECS if reg != missing)]
    if (machine.tags != {spill} or bytes(machine.data[spill + i] for i in range(8)) != sentry.to_bytes(8, "little")
            or list(registers) != expected):
        raise ValueError("unexpected packet guard register or spill authority")
    overlapping = [reg for reg, item in registers.items() if item["overlaps"]]
    return {
        "guard_pc": machine.pc, "registers": registers, "spills": {},
        "overlapping_registers": len(overlapping), "overlapping_spills": 0,
        "other_overlapping_registers": [reg for reg in overlapping if reg in {"c2", "c4"}],
    }


type _Instruction = tuple[str, list[int]]


@dataclass
class _Roundtrip:
    """Inspect the interpreter's memory before the first validator and resumed caller instructions."""

    call: caller.Invocation
    raw: int
    expected: Record
    truncated: bool
    routines: holdfast_packet_loans.Routines | None = None
    phase: str = field(default="setup", init=False)
    local_transfers: int = field(default=0, init=False)

    def _objects(self, machine: _Execution, *, returned: bool) -> None:
        bases = self.call.bases

        def require(address: int, data: bytes, label: str) -> None:
            for at, value in enumerate(data, address):
                if machine.data.get(at) != value or (at & ~7) in machine.tags:
                    raise ValueError(f"packet {label} byte or tag differs at {at:#x}")

        # Read the actual stack state, independently of the ordered store projection.
        destination = bytes.fromhex(self.expected["after" if returned else "before"])
        source = bytes.fromhex(self.expected["input"])
        src = 68 if self.expected["case"] == "overlap" else 128
        for role, start, values in (("destination_descriptor", 64, destination), ("packet_descriptor", src, source)):
            require(bases[role], struct.pack("<QQQIII", start, start, len(values), 1, 1, 1), role)
            require(bases["arena"] + start, values, f"{role} backing")
        if returned:
            error = self.expected["error"]
            success = int(error == 0)
            copied = source[1] if success else 0
            cursor, length = (68, copied) if success else (64, len(destination))
            # Include the final write bit even for an empty successful loan.
            require(bases["result"], struct.pack("<IIQQQQIII", success, error, copied, cursor, cursor, length,
                                                 success, success, 0), "published result")

    def observe(self, machine: _Execution, effects: list[str]) -> None:
        if self.phase == "returned":
            return
        pc = machine.pc
        if pc == self.call.guard:
            if self.phase != "setup":
                raise ValueError("packet startup repeated the guard")
            self.phase = "guard"
        if pc == self.raw:
            if (self.truncated or self.phase != "guard"
                    or any(machine.registers.get(r) != self.call.registers[r] for r in (1, 2, 10, 11, 12, 13, 14))):
                raise ValueError("unexpected packet validator entry or arguments")
            self._objects(machine, returned=False)
            self.phase = "validator"
        if pc == self.call.resume:
            if self.truncated:
                if self.phase != "guard" or machine.registers.get(10) != (0, 1):
                    raise ValueError("packet startup did not refuse the truncated descriptor")
            else:
                if self.phase != "validator":
                    raise ValueError("packet returned without entering the validator")
                self._objects(machine, returned=True)
                if self.routines is not None:
                    holdfast_packet_loans.exercise(self.routines, machine, self.call, self.expected)
            self.phase = "returned"
            return
        for event in effects:
            if not event.startswith(("R ", "W ")):
                continue
            kind, address, width, _, _ = event.split()
            at = int(address, 16)
            # The first 256 bytes are reserved for private register saves.
            base = self.call.stack_base
            if not base + 256 <= at < at + int(width) <= base + compiler_diff.STACK_BYTES:
                raise ValueError("packet transfer outside the active stack")
            if self.phase == "guard" or (self.phase == "setup" and kind != "W"):
                raise ValueError("packet startup read or guard transfer before validator entry")
            self.local_transfers += 1


@dataclass
class _Entry:
    """Capture the decoded call site and guard while checking the original Sail trace."""

    call: caller.Invocation
    raw: int
    roundtrip: _Roundtrip | None = None
    registers: memory.Registers = field(default_factory=dict)
    bounds: dict[int, tuple[int, int]] = field(default_factory=dict)
    site: dict[int, _Instruction] = field(default_factory=dict)
    guard: dict[int, _Instruction] = field(default_factory=dict)

    def record(self, machine: _Execution, op: str, args: list[int]) -> None:
        pc = machine.pc
        if self.call.resume - 16 <= pc < self.call.resume:
            if pc == self.call.resume - 16:
                self.registers = machine.registers.copy()
                self.bounds = machine.bounds.copy()
            self.site[pc] = op, args
        elif self.call.guard <= pc < self.call.refusal + 8:
            self.guard[pc - self.call.guard] = op, args

    def start(self) -> _Execution:
        # No backing bytes are supplied. Both routes must finish without a transfer.
        machine = _Execution()
        machine.pc = self.call.resume - 16
        machine.registers = self.registers.copy()
        machine.bounds = self.bounds.copy()
        return machine

    def refusals(self) -> Iterator[tuple[int, str, _Execution]]:
        """Keep every other argument and alter one property of the selected grant."""
        for index, (role, reg, size, rights) in enumerate(packet._GUARD_SPECS):
            base = self.call.bases[role]
            bits = self.registers[reg][1]
            for reason, tag, value in (
                ("tag", 0, bits),
                ("sealed", 1, caller._DEVELOPMENT_PCC | caller._FORWARD | self.call.guard),
                ("sealed", 1, caller._DEVELOPMENT_PCC | caller._BACKWARD | self.call.resume),
                ("cursor", 1, bits + 1),
            ):
                machine = self.start()
                machine.registers[reg] = tag, value
                yield reg, reason, machine
            permissions, wrong_permissions = {2: (1, 2), 6: (2, 1)}[rights]
            changes = [
                ("alignment", base + 2, size, permissions),
                ("length", base, size - 8, permissions),
                ("length", base, size + 8, permissions),
                ("permissions", base, size, wrong_permissions),
            ]
            if index:
                changes.append(("order", base - 8, size, permissions))
            for reason, start, length, mask in changes:
                machine = self.start()
                value = caller._data_capability(start, length, mask)
                machine.registers[reg] = 1, value
                extent = start, start + length
                if machine.bounds.setdefault(value // caller._ADDRESS_LIMIT, extent) != extent:
                    raise ValueError("ambiguous packet probe bounds")
                yield reg, reason, machine

    def route(self, machine: _Execution, guard: Mapping[int, _Instruction], reject_at: int | None) -> int:
        """Check the first outgoing PC, exact refusal edge and both sentries."""
        call = self.call
        branch = None
        for step in range(1, _DISPATCH_BOUND + 1):
            pc = machine.pc
            op, args = self.site[pc] if pc in self.site else guard[pc - call.guard]
            if op in _WIDTH or op == "cspecialrw":
                raise ValueError("packet sentry or guard attempted a non-register transfer")
            machine.step(op, args)
            if machine.pc == call.refusal:
                branch = pc - call.guard
            if machine.pc in (self.raw, call.resume):
                count = step
                break
        else:
            raise ValueError("packet guard exceeded the sentry step bound")
        regs = machine.registers
        if (branch != reject_at or machine.pc != (self.raw if reject_at is None else call.resume)
                or regs[1] != (1, caller._DEVELOPMENT_PCC | caller._BACKWARD | call.resume)
                or regs[14] != (1, caller._DEVELOPMENT_PCC | caller._FORWARD | call.guard)
                or regs[2] != self.registers[2]):
            raise ValueError("packet guard branch, exit or sentries differ")
        if reject_at is None:
            if any(regs[reg] != self.registers[reg] for _, reg, _, _ in packet._GUARD_SPECS):
                raise ValueError("packet guard changed the raw arguments")
        elif regs[10] != (0, 1):
            raise ValueError("packet guard refusal status differs")
        return count


def _guard_replay(entries: Mapping[str, _Entry]) -> dict[str, int]:
    """Join the observed relative guard words across images, including the refusal stub."""
    if tuple(entries) != ALL_CASES:
        raise ValueError("incomplete packet sentry population")
    guard: dict[int, _Instruction] = {}
    for entry in entries.values():
        for offset, instruction in entry.guard.items():
            if guard.setdefault(offset, instruction) != instruction:
                raise ValueError("packet guard instructions differ across images")
    # Pair each IDL check with its observed conditional branch in program order.
    # The first object has no predecessor whose end might exceed its base.
    checks = ["tag", "sealed", "cursor", "alignment", "length", "permissions"]
    fields = [(reg, key) for i, (_, reg, _, _) in enumerate(packet._GUARD_SPECS)
              for key in (checks if i == 0 else [*checks, "order"])]
    branches = [pc for pc, (op, _) in sorted(guard.items()) if op in ("beq", "bne", "bltu")]
    offsets = dict(zip(fields, branches, strict=True))
    peak = refusals = 0
    for name, entry in entries.items():
        if sorted(guard) != list(range(0, entry.call.refusal + 8 - entry.call.guard, 4)):
            raise ValueError("incomplete packet guard instruction coverage")
        truncated = name == "truncated"
        bound = offsets[13, "length"] if truncated else None
        peak = max(peak, entry.route(entry.start(), guard, bound))
        if truncated:
            continue
        covered = set()
        for reg, reason, machine in entry.refusals():
            branch = offsets[reg, reason]
            peak = max(peak, entry.route(machine, guard, branch))
            covered.add(branch)
            refusals += 1
        if covered != set(branches):
            raise ValueError("untested packet guard refusal edge")
    return {"calls": len(entries), "refusals": refusals, "peak_steps": peak, "step_bound": _DISPATCH_BOUND}


class Decoder:
    """Use the same restricted scalar instruction set for histories and predicted refusals."""

    def __init__(self) -> None:
        self.names = {row: name for name, row in dialect.TABLE.items()}
        self.rows = packet._scalar_profile_rows_by_opcode()

    def decode(self, word: int) -> _Instruction:
        row, = (row for row in self.rows[word & 127] if packet._row_matches_word(word, row))
        return self.names[row], [packet._decode_slot(word, slot) for slot in row.slots]


def _replay(records: list[str], call: caller.Invocation | None, *,
            entry: _Entry | None = None,
            visits: list[int] | None = None,
            switches: Counter[str] | None = None,
            stack: holdfast_packet_stack.PhysicalStack | None = None) -> tuple[dict[str, int], dict[str, Any]]:
    """Decode the FreeHold dialect afresh and compare each successor and complete effect list."""
    decoder = Decoder()
    counts: Counter[str] = Counter()
    machine = _Execution()
    authority = {}
    switch = None
    if switches is not None:
        if stack is None or call is None:
            raise ValueError("packet switch requires physical stack checks")
        switch = holdfast_packet_switch.Switch(decoder, call.stack_base)
    for record, *effects in trace.instruction_groups(records):
        if switch is not None and switches is not None:
            switches["instructions"] += switch.interrupt(machine)
            switches["cuts"] += 1
        if call is not None and machine.pc == call.guard:
            if authority:
                raise ValueError("unexpected re-entry into the packet guard")
            authority = guard_authority(machine, call.bases["arena"])
        _, pc, encoded = record.split()
        word = int(encoded, 16)
        op, args = decoder.decode(word)
        if stack is not None:
            stack.observe(machine, op, args, effects)
        if entry is not None:
            entry.record(machine, op, args)
            if entry.roundtrip is not None:
                entry.roundtrip.observe(machine, effects)
        if machine.pc != int(pc, 16) or machine.step(op, args) != effects:
            raise ValueError(f"packet replay PC or effects differ for {op} at {pc}")
        if visits is not None:
            slot, remainder = divmod(int(pc, 16) - asm.TEXT_BASE, 4)
            if remainder or not 0 <= slot < len(visits):
                raise ValueError(f"packet retirement outside linked words at {pc}")
            visits[slot] += 1
        counts[op] += 1
    if stack is not None:
        stack.finish(machine)
    if entry is not None and entry.roundtrip is not None and entry.roundtrip.phase != "returned":
        raise ValueError("incomplete packet startup or return")
    return dict(counts), authority


def _review(name: str, call: caller.Invocation, events: list[memory.Access], *, linked: bool) -> str:
    """Construct the expected theorem type from actual IDL arguments and byte effects."""
    arguments = []
    for role, _, size, mask in packet._GUARD_SPECS:
        address = call.bases[role]
        fields = "32 permission" if name == "truncated" and role == "packet_descriptor" else f"{size} {mask}"
        arguments.append(f"(G.mkCapArg 1 0 {address} {address} {fields})")
    caps = "(G.mkEntryArgs " + " ".join(arguments) + ")"
    label = name.replace("-", "_")
    if name == "truncated":
        claim = f"forall permission, G.run_entry_guard {caps} = G.ExitRefuse 1"
    else:
        stores: list[str] = []
        for step in call.setup:
            for effect in step.effects:
                if not effect.startswith("W "):
                    continue
                _, addr, width, tag, raw = effect.split()
                data = bytes.fromhex(raw)[::-1]
                if len(data) != int(width):
                    raise ValueError("packet caller store width differs")
                for at, byte in enumerate(data, int(addr, 16)):
                    if call.bases["arena"] <= at < call.objects_end:
                        if tag != "0":
                            raise ValueError("tagged packet caller initialization")
                        stores.append(f"({at}, Some {byte})")
        # The input map uses the most recent write first. Keep duplicate writes in the overlap case.
        initial = ";\n    ".join(reversed(stores))
        effects = ";\n    ".join(f"{'Read' if kind == 'R' else 'Write'} {at} {byte}" for kind, at, byte in events)
        if linked:
            return execution.review(label, caps[1:-1], initial, effects)
        claim = f"PacketHistoryReview.conclusion extracted_model erased_run\n    {caps} [{initial}] [{effects}]"
    return f"Definition reviewed_{label} :\n  {claim}\n  := ObservedPacket.observed_{label}.\n"


def _review_source(declarations: list[str], *, linked: bool) -> bytes:
    imports = ("Require Import packet_history_review packet_history packet_publication_review packet_context_review.\n"
               "Require Import packet_footprint PacketAuthoredBinding.\n" if linked else
               "Require Import packet_history_review packet_history PacketAuthoredBinding.\n")
    preamble = (
        "From Stdlib Require Import Lists.List NArith.NArith.\n"
        f"{imports}"
        "Require ObservedPacket.\n"
        "Import ListNotations PacketHistory PacketAuthoredBinding.PacketAuthoredBinding.\n"
        "Local Open Scope N_scope.\n"
    )
    return (preamble + "".join(declarations)).encode("ascii")


def _proof(report: Record, closure: Record, core: Record, declarations: list[str], directory: Path | None,
           linked: execution.Linked | None) -> int:
    review_source = _review_source(declarations, linked=linked is not None)
    if linked is not None:
        expected_proof = linked.proof(closure, core["rocq"]["unit_sha256"], review_source)
        _match(report["rocq"], expected_proof, "theorem, assumption or projection inventory")
        return len(expected_proof["theorems"])
    review = digest_bytes(review_source)
    generated = {"ObservedPacket.v": _OBSERVED, "ReviewedPacket.v": review}
    if directory is not None:
        for filename, expected in generated.items():
            holdfast_packet_entry._read_bound(directory / filename, expected)
    names = [name.replace("-", "_") for name in ALL_CASES]
    theorems = [
        "PacketHistory.publication_agrees", "PacketHistory.replay_sound", "PacketHistory.check_sound",
        "PacketHistory.observed_sound", *(f"observed_{name}" for name in names), "changed_histories_refused",
        "PacketHistoryReview.reviewed_history", *(f"ReviewedPacket.reviewed_{name}" for name in names),
    ]
    units = ("packet_history.v", "packet_history_claim.v", "packet_history_review.v")
    additions = {name: closure[f"tools/rocq/{name}"] for name in units}
    _match(report["rocq"], {
        "axioms": [], "rocq_verified": True, "theorems": theorems,
        "unit_sha256": {**core["rocq"]["unit_sha256"], **additions, **generated},
    }, "theorem, assumption or projection inventory")
    return len(theorems)


def _spill(step: caller._Step, fields: list[str], registers: memory.Registers,
           spills: dict[int, tuple[int, int, int]]) -> None:
    """Check tagged saves, local temporaries and their reloads within a live frame."""
    kind, address, size, tag, raw = fields
    at, width, value = int(address, 16), int(size), int(raw, 16)
    load = kind == "R"
    if tag == "1":
        op = "lc" if load else "sc"
        reg, offset, base = (packet._decode_slot(step.word, slot) for slot in dialect.TABLE[op].slots)
        if (width != 8 or base != 2 or at != registers[2][1] % caller._ADDRESS_LIMIT + offset
                or (not load and registers.get(reg) != (1, value))):
            raise ValueError("packet history tagged stack address or source differs")
        effects = [" ".join(fields)]
        if load:
            effects.append(caller._write(reg, value, tagged=True))
        step.check(step.pc, op, [reg, offset, base], effects, "packet history tagged spill differs")
    else:
        op = ("l" if load else "s") + {4: "w", 8: "d"}[width]
        base = registers[step.word >> 15 & 31]
        if base[1] // caller._ADDRESS_LIMIT != registers[2][1] // caller._ADDRESS_LIMIT:
            raise ValueError("packet history temporary lacks stack authority")
        memory._scalar(step, fields, registers, op)
    key = (width, int(tag), value)
    if load:
        if spills.get(at) != key:
            raise ValueError("packet history reload differs from a live spill")
    else:
        # Local fields are aligned 32- or 64-bit objects. A partial write invalidates the larger save.
        for old in (at & ~7, at, at + 4):
            if old in spills and old < at + width and old + spills[old][0] > at:
                del spills[old]
        spills[at] = key


def _body(call: caller.Invocation, expected: Record, accesses: list[memory.Access], *,
          truncated: bool, grants: list[str] | None) -> tuple[list[memory.Access], int]:
    """Check each argument access at its actual PC, through the original caller's return."""
    arena, result, dst, src = (call.bases[role] for role, *_ in packet._GUARD_SPECS)
    registers = call.registers.copy()
    registers[0] = (0, 0)
    stack = registers[2]
    frame = stack[1] % caller._ADDRESS_LIMIT
    top = call.stack_base + compiler_diff.STACK_BYTES
    if (arena != frame or frame + execution.CALLER_BYTES != top
            or (result, dst, src) != (arena + 136, arena + 192, arena + 232)):
        raise ValueError("packet history caller frame differs")
    # Every address within an argument retains its exact, narrowed metadata.
    authority = {
        at: registers[reg][1] // caller._ADDRESS_LIMIT
        for role, reg, size, _ in packet._GUARD_SPECS
        for at in range(call.bases[role], call.bases[role] + size)
    }
    publication = memory._Publication.for_objects(expected, call.memory, arena, result, dst, src)
    events: list[memory.Access] = []
    observed: list[memory.Access] = []
    spills: dict[int, tuple[int, int, int]] = {}
    peak = 0
    links = [] if truncated else [(call.resume, stack)]
    for index, step in enumerate(call.body):
        if step.pc == call.resume:
            if (links or registers[1] != (1, caller._DEVELOPMENT_PCC | caller._BACKWARD | call.resume)
                    or registers[2] != stack):
                raise ValueError("packet history caller link or stack not restored")
            _readback(call.body[index:], expected["error"], result, truncated=truncated)
            break
        if not links or step.pc < call.refusal + 8:
            raise ValueError("packet history escaped the validator")
        if packet._row_matches_word(step.word, dialect.TABLE["cjal"]):
            rd, displacement = (packet._decode_slot(step.word, slot) for slot in dialect.TABLE["cjal"].slots)
            target = step.pc + displacement
            if call.body[index + 1].pc != target:
                raise ValueError("packet history direct jump differs")
            if rd:
                links.append((step.pc + 4, registers[2]))
                link = caller._DEVELOPMENT_PCC | caller._BACKWARD | (step.pc + 4)
                step.check(step.pc, "cjal", [1, target], caller._write(1, link, tagged=True), "packet link differs")
        elif packet._row_matches_word(step.word, dialect.TABLE["cjalr"]):
            resume, saved = links.pop()
            link = caller._DEVELOPMENT_PCC | caller._BACKWARD | resume
            step.check(step.pc, "cjalr", [0, 1, 0], None, "packet history return differs")
            if call.body[index + 1].pc != resume or registers[1] != (1, link) or registers[2] != saved:
                raise ValueError("packet history return bypassed saved link or stack")
        for effect in step.effects:
            fields = effect.split()
            kind = fields[0]
            if kind == "X":
                reg, tag, bits = int(fields[1]), int(fields[2]), int(fields[3], 16)
                registers[reg] = tag, bits
                if reg == 2:
                    depth = frame - bits % caller._ADDRESS_LIMIT
                    if tag != 1 or bits != stack[1] - depth or depth % 16 or not 0 <= depth <= frame - call.stack_base:
                        raise ValueError("packet history stack authority differs")
                    peak = max(peak, depth)
                    spills = {addr: value for addr, value in spills.items() if addr >= frame - depth}
            elif kind in {"R", "W"}:
                at, width = int(fields[1], 16), int(fields[2])
                if width not in {1, 4, 8} or at % width or len(fields[4]) != 2 * width:
                    raise ValueError("packet history transfer width or alignment differs")
                cursor = registers[2][1] % caller._ADDRESS_LIMIT
                base_register = step.word >> 15 & 31
                if grants is not None and base_register != 2:
                    saved_links = [resume for resume, _ in reversed(links)]
                    saved_links.append(holdfast_packet_stack.OUTER_RETURN)
                    grants.append(execution.grant(step.pc, step.word, saved_links, top - cursor, top - at, width))
                if cursor <= at < at + width <= frame:
                    _spill(step, fields, registers, spills)
                    continue
                # A stack-derived pointer can address the same bytes. Require the packed IDL authority.
                tag, base = registers[base_register]
                if tag != 1 or base // caller._ADDRESS_LIMIT != authority.get(at):
                    raise ValueError("packet history transfer lacks its argument authority")
                if at < result:
                    publication.expect(None)
                    observed.append(memory._byte(step, fields, registers, arena))
                else:
                    publication.access(step, fields, registers)
                events.extend((kind, address, byte) for address, byte in enumerate(bytes.fromhex(fields[4])[::-1], at))
    else:
        raise ValueError("packet history did not resume")
    if not truncated:
        publication.finish()
    _match(observed, accesses, "ordered arena operations")
    return events, peak


def _readback(steps: list[caller._Step], error: int, result: int, *, truncated: bool) -> None:
    """Check the resumed caller's result loads, stacked outer link and only HTIF write."""
    sentry = caller._DEVELOPMENT_PCC | caller._BACKWARD | holdfast_packet_stack.OUTER_RETURN
    loads = [] if truncated else [f"R {result:016X} 4 0 {int(error == 0):08X}", f"R {result + 4:016X} 4 0 {error:08X}"]
    loads.extend([f"R {result - 136 + 304:016X} 8 1 {sentry:016X}", f"W {asm.DATA_BASE:016X} 8 0 0000000000000001"])
    _match([e for step in steps for e in step.effects if e.startswith(("R ", "W "))], loads, "caller readback")


def _case(name: str, report: Record, call: Record, protected: Record, logs: Mapping[str, bytes],
          layout: dict[str, Any], component: bytes, directory: Path | None,
          accesses: list[memory.Access], linked: execution.Linked | None, *,
          switches: Counter[str] | None = None,
          entries: dict[str, _Entry] | None = None,
          routines: holdfast_packet_loans.Routines | None = None) -> tuple[str, int, int]:
    case = report["cases"][name]
    executable = _image(directory, name, case, component) if directory is not None else None
    records = _records(report, name, case, logs[name], executable)
    invocation = caller.invocation(records, name, case["symbols"], case["result_address"], layout)
    truncated = name == "truncated"
    grants: list[str] = []
    events, peak = _body(invocation, call, accesses, truncated=truncated,
                         grants=grants if linked is not None else None)
    raw = case["symbols"][packet.RAW_ENTRY_SYMBOL]
    entry = None
    if entries is not None:
        entry = entries[name] = _Entry(invocation, raw)
        if linked is not None and linked.roundtrip:
            entry.roundtrip = _Roundtrip(invocation, raw, call, truncated, routines)
    stack = (holdfast_packet_stack.PhysicalStack(invocation, truncated=truncated)
             if linked is not None and linked.verdict else None)
    words = (raw - asm.TEXT_BASE) // 4 + 12
    if not 0 < words <= (asm.DATA_BASE - asm.TEXT_BASE) // 4:
        raise ValueError(f"{name} linked text crosses the data boundary")
    visits = [0] * words if linked is not None and linked.storage else None
    counts, authority = _replay(records, invocation if linked is not None else None, entry=entry, stack=stack,
                                visits=visits, switches=switches)
    observation = {
        "guard_pc": invocation.guard, "resume_pc": invocation.resume,
        "body_pc": None if truncated else raw, "refusal_pc": invocation.refusal if truncated else None,
        "packet_capability_length": 32 if truncated else 40, "guard_memory_events": 0,
        "result_address": invocation.bases["result"],
        "outcome": "descriptor-refused" if truncated else _OUTCOMES[call["error"]],
        "normalized_trace_digest": trace.digest(records), "symbols": case["symbols"],
    }
    if name in {"short", "overlap", "truncated"}:
        _match({key: protected["cases"][name][key] for key in observation}, observation,
               f"{name} three-case protected report")
    if not truncated:
        observation["validator"] = {**call, "resume_pc": invocation.resume}
    if visits is not None:
        observation["retirements_by_word"] = visits
    if linked is not None:
        total = execution.CALLER_BYTES + peak
        if total > execution.FRAME_BOUND:
            raise ValueError("protected packet caller and validator exceed the linked frame bound")
        observation["guard_data_authority"] = authority
        observation["observed_peak_frame_bytes"] = total
        registers = [int(reg["bits"], 16) for reg in authority["registers"].values()]
        linked.observe(name, executable, words, grants, records, registers, visits)
    _match(case, {
        **observation, "entry_binding": {
            "guard_symbol": packet.CHECKED_ENTRY_SYMBOL, "guard_bind": "STB_GLOBAL", "guard_pc": invocation.guard,
            "raw_symbol": packet.RAW_ENTRY_SYMBOL, "raw_bind": "STB_LOCAL", "raw_pc": raw,
        },
        "scalar_words": words, "localized_exports": _LOCAL,
        "replayed_instructions": counts, "assembly_sha256": case["assembly_sha256"], "elf_sha256": case["elf_sha256"],
        "log_sha256": digest_bytes(logs[name]), "process": case["process"],
    }, f"{name} instructions, entry or result")
    return _review(name, invocation, events, linked=linked is not None), sum(counts.values()), peak


def _identity(report: Record, handoff: Record, protected: Record, receipt: Record) -> None:
    _match(sorted(report), sorted([
        "cases", "compiler_processes", "component_assembly_sha256", "component_sha256",
        "deployed_claims_closed", "directory", "execution_scope", "preprocessed_sha256",
        "producer_revision", "producers", "rocq", "scope", "source_closure_sha256", "source_sha256",
    ]), "report fields")
    closure = handoff["source_closure"]
    linked = holdfast_handoff_census.requires_packet_execution(handoff["git_revision"])
    sources = holdfast_handoff_census.reviewed_sources(handoff["git_revision"])
    for path, digest in sources.items():
        if path.startswith(("tools/rocq/packet_", "tools/toolchain/packet_")):
            _match(closure[path], digest, path)
    _match(report["source_closure_sha256"], digest_bytes(_canonical(closure)), "source closure")
    _match(report["producer_revision"], handoff["git_revision"], "producer revision")
    _match(report["source_sha256"], closure["examples/first_slice.hf"], "source")
    _match(receipt["source_sha256"], report["source_sha256"], "first-slice input")
    _match(receipt["producer_revision"], report["producer_revision"], "first-slice revision")
    fields = ("producer_revision", "source_sha256", "component_sha256", "preprocessed_sha256",
              "component_assembly_sha256", "producers")
    _match([report[key] for key in fields], [protected[key] for key in fields], "protected compiler binding")
    tools = receipt["execution_inputs"]["files"]
    _match(report["producers"], {"ccomp": tools["ccomp"], "simulator": tools["simulator"],
                                 "configuration": tools["profile"]}, "target tools")
    _match(report["deployed_claims_closed"], False, "deployed claims")
    _match(report["scope"], _SCOPE, "scope")
    cases = report["cases"]
    _match(sorted(cases), sorted(ALL_CASES), "case inventory")
    premises = {
        **protected["execution_scope"]["premises"],
        "cross_check": "The harness starts with a tagged data root at zero and the privileged code root. "
                       "Replay covers exact bounds and the harness permission shapes.",
    }
    if linked:
        premises.update({
            "flow": "Sequential scalar instructions fall through. Sentry setup is uninterrupted. "
                    "Returns follow saved continuations, with no trap or asynchronous transfers. "
                    "Argument projections obey the 36-bit address bound.",
            "caller": "Caller replay assumes the harness data and code roots, exact capability operations "
                      "and uninterrupted execution from startup through the guard.",
        })
    _match(report["execution_scope"], {
        "endpoint": _SCOPE, "validation": "simulator-observed", "instruction_limit": _LIMIT,
        "cases": {name: {
            "elf_sha256": row["elf_sha256"],
            "linked_path": [packet.CHECKED_ENTRY_SYMBOL, packet.REFUSAL_SYMBOL if name == "truncated"
                            else packet.RAW_ENTRY_SYMBOL, _RESUME],
            "observation": "Descriptor bound refusal before metadata reads" if name == "truncated" else row["outcome"],
        } for name, row in cases.items()},
        "premises": premises,
    }, "execution scope")


def verify(report: Record, handoff: Record, protected: Record, receipt: Record, logs: Mapping[str, bytes], *,
           core: Record, directory: Path | None = None, switch_cuts: bool = False) -> dict[str, Any]:
    """Read every report-bound trace. In a live replay also bind the ELF and generated proof bytes."""
    try:
        _identity(report, handoff, protected, receipt)
        _match(sorted(logs), sorted(ALL_CASES), "trace inventory")
        component = _compiler(report, directory)
        layout_raw = (find_root() / packet.CALL_LAYOUT_REL).read_bytes()
        packet._call_layout_digest(layout_raw)
        layout = json.loads(layout_raw, object_pairs_hook=unique_object)
        if "entry_scenarios" not in memory.identities(receipt):
            raise ValueError("protected histories require reviewed first-slice cases")
        calls = receipt["target_entry_observations"]["first_slice"]["calls"]
        scenarios = {item["case"]: item for item in calls}
        accesses = holdfast_native_execution.expected_packet_memory(calls)
        subjects = []
        declarations = []
        sentry = holdfast_handoff_census.requires_packet_sentry(handoff["git_revision"])
        roundtrip = holdfast_handoff_census.requires_packet_roundtrip(handoff["git_revision"])
        through_close = holdfast_handoff_census.requires_packet_handoff(handoff["git_revision"])
        schedule = holdfast_handoff_census.requires_packet_schedule(handoff["git_revision"])
        verdict = holdfast_handoff_census.requires_packet_verdict(handoff["git_revision"])
        storage = holdfast_handoff_census.requires_packet_storage(handoff["git_revision"])
        owner = holdfast_handoff_census.requires_packet_owner(handoff["git_revision"])
        entries: dict[str, _Entry] | None = {} if sentry else None
        linked = (execution.Linked(directory, calls, sentry=sentry, roundtrip=roundtrip, handoff=through_close,
                                   schedule=schedule, verdict=verdict, storage=storage, owner=owner)
                  if holdfast_handoff_census.requires_packet_execution(handoff["git_revision"]) else None)
        routines = holdfast_packet_loans.Routines.from_layout(layout) if through_close else None
        if linked is not None and directory is not None and routines is not None:
            linked.check_routines(routines)
        retired = peak = 0
        switches: Counter[str] | None = Counter() if switch_cuts else None
        for name in ALL_CASES:
            case = report["cases"][name]
            scenario = scenarios["short" if name == "truncated" else name]
            review, count, depth = _case(name, report, scenario, protected, logs, layout, component, directory,
                                         accesses.get(name, []), linked, entries=entries, routines=routines,
                                         switches=switches)
            declarations.append(review)
            retired += count
            peak = max(peak, depth)
            subjects.append([name, case["assembly_sha256"], case["elf_sha256"], case["process"]["stdout_sha256"]])
        theorems = _proof(report, handoff["source_closure"], core, declarations, directory, linked)
        _match(digest_bytes(_canonical(sorted(subjects))), _SUBJECTS, "assembly, ELF or simulator bytes")
        result: dict[str, Any] = {
            "cases": len(declarations), "theorems": theorems, "retired": retired, "peak_stack_bytes": peak,
            "rx_sha256": _COMPONENT, "axioms": [], "deployed_claims_closed": False,
        }
        if switches is not None:
            _match(switches["cuts"], retired, "switch coverage")
            result["switch_cuts"] = dict(switches)
        if linked is not None:
            result.update(frame_bound_bytes=execution.FRAME_BOUND, observed_peak_frame_bytes=peak + execution.CALLER_BYTES,
                          indirect_accesses=sum(linked.indirect.values()))
        if entries is not None:
            result["guard_replay"] = _guard_replay(entries)
            if roundtrip:
                checked = [e.roundtrip for e in entries.values() if e.roundtrip is not None]
                if len(checked) != len(ALL_CASES):
                    raise ValueError("incomplete packet startup population")
                result["roundtrip"] = {
                    "validated": sum(not item.truncated for item in checked),
                    "refused": sum(item.truncated for item in checked),
                    "local_transfers": sum(item.local_transfers for item in checked),
                }
    except (AttributeError, KeyError, IndexError, TypeError, OverflowError, dialect.AsmError) as error:
        raise ValueError(f"invalid protected packet history: {error}") from error
    return result
