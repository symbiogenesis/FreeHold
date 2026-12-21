# SPDX-License-Identifier: Apache-2.0
"""Controls for the [packet byte trace](../vos/holdfast_packet_memory.py#verify)."""

import gzip
import json
import struct
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tests.harness import Case, ensure
from vos import (
    asm,
    compiler_diff,
    dialect,
    holdfast_handoff_census,
    holdfast_packet_memory,
    image,
    trace,
)
from vos import holdfast_packet_caller as caller
from vos.holdfast_native_execution import PACKET_CASES
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

_STACK = asm.DATA_BASE + 256
_TOP = _STACK + compiler_diff.STACK_BYTES
_ARENA = _TOP - 136
_ENTRY = asm.TEXT_BASE + 128


def _fixture(directory: Path) -> tuple[dict[str, Any], list[str]]:
    text = bytearray(160)
    lines: list[str] = []
    order = 0

    def issue(pc: int, instruction: str, operands: list[int], *effects: str) -> None:
        nonlocal order
        word = dialect.encode(instruction, operands, pc)
        offset = pc - asm.TEXT_BASE
        text[offset:offset + 4] = word.to_bytes(4, "little")
        lines.extend([f"I {order} {pc:016X} {word:08X}", *effects])
        order += 1

    bits = caller._data_capability(_STACK, compiler_diff.STACK_BYTES, caller._STACK) - _STACK
    issue(asm.TEXT_BASE, "cmove", [2, 5], caller._write(2, bits + _TOP - 320, tagged=True))
    issue(asm.TEXT_BASE + 4, "cincoffsetimm", [10, 2, 184], caller._write(10, bits + _ARENA, tagged=True))
    calls = []
    pc = asm.TEXT_BASE + 8
    for name in PACKET_CASES:
        link = caller._DEVELOPMENT_PCC | caller._BACKWARD | (pc + 4)
        issue(pc, "cjal", [1, _ENTRY], caller._write(1, link, tagged=True))
        pc += 4
        calls.append({"case": name, "resume_pc": pc, "mismatches": [], "input": "", "before": ""})
        for index in range(2):
            issue(_ENTRY + index * 4, "lbu", [7, 128, 10], f"R {_ARENA + 128:016X} 1 0 AB", caller._write(7, 171))
        issue(_ENTRY + 8, "sb", [7, 64, 10], f"W {_ARENA + 64:016X} 1 0 AB")
        issue(_ENTRY + 12, "cjalr", [0, 1, 0])
    issue(pc, "sd", [5, 0, 31], f"W {asm.DATA_BASE:016X} 8 0 0000000000000001")
    elf = image.elf_bytes([
        image.FixedSection(".text", asm.TEXT_BASE, bytes(text), executable=True),
        image.FixedSection(".data", asm.DATA_BASE, bytes(_TOP - asm.DATA_BASE), writable=True),
    ], {"PrepareAndValidatePacket": (".text", _ENTRY), "tohost": (".data", asm.DATA_BASE),
        "ComputePacketChecksum": (".text", _ENTRY + 16),
        "__holdfast_stack": (".data", _STACK), "__holdfast_stack_top": (".data", _TOP)}, asm.TEXT_BASE)
    (directory / "first_slice.elf").write_bytes(elf)
    proc = {
        "command": ["sim", "--config", "profile", "--trace-commit", "--inst-limit", str(compiler_diff.INST_LIMIT),
                    "--terminal-log", "/work/first_slice.term", "/work/first_slice.elf"],
        "returncode": 0, "log": "/work/first_slice.sail.log",
    }
    return {
        "producer_revision": holdfast_handoff_census.HEADER_REVISION,
        "directory": "/work", "artifacts_sha256": {"/work/first_slice.elf": digest_bytes(elf)},
        "execution_inputs": {"files": {"simulator": {"path": "sim"}, "profile": {"path": "profile"}}},
        "target_entry_observations": {"first_slice": {
            "scope": "compiled-development-scalar-descriptor", "entry_pc": _ENTRY, "calls": calls,
        }},
        "compcert_sail": {"programs": [{"name": "first_slice", "processes": [{}, {}, {}, proc]}], "sail_verdict": "pass"},
    }, lines


def _bind(directory: Path, receipt: dict[str, Any], lines: list[str], stderr: bytes = b"log\n") -> None:
    stdout = ("\n".join([*lines, "SUCCESS"]) + "\n").encode()
    (directory / "first_slice.sail.log").write_bytes(stdout + stderr)
    target = receipt["compcert_sail"]
    records = trace.normalize_commit(lines)
    target.update(sail_records=len(records), sail_trace_digest=trace.digest(records))
    proc = target["programs"][0]["processes"][-1]
    proc.update(stdout_bytes=len(stdout), stderr_bytes=len(stderr), stdout_sha256=digest_bytes(stdout),
                stderr_sha256=digest_bytes(stderr), log_sha256=digest_bytes(stdout + stderr))
    receipt["artifacts_sha256"][proc["log"]] = proc["log_sha256"]


def _refuses(directory: Path, receipt: dict[str, Any], reason: str) -> None:
    try:
        holdfast_packet_memory.verify(directory, receipt)
    except ValueError as exc:
        ensure(reason in str(exc), f"expected {reason}, got {exc}")
    else:
        raise AssertionError(f"packet trace accepted {reason}")


def _calls() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        receipt, lines = _fixture(directory)
        _bind(directory, receipt, lines)
        result, checksums = holdfast_packet_memory.verify(directory, receipt)
        ensure(not checksums, "framing refusals must skip the checksum")
        expected = [("R", 128, 171), ("R", 128, 171), ("W", 64, 171)]
        ensure(tuple(result) == PACKET_CASES and all(events == expected for events in result.values()),
               "packet calls lost address order, repeated reads or byte values")
        # The same image can omit a call or reach the saved PC without retiring the return.
        skipped = [line for line in lines if not line.startswith("I 6 ")]
        for variant, reason in ((skipped, "return bypassed"), (lines[:4] + lines[-2:], "incomplete")):
            renumbered = []
            order = 0
            for line in variant:
                if line.startswith("I "):
                    renumbered.append(f"I {order} {line.split(' ', 2)[2]}")
                    order += 1
                else:
                    renumbered.append(line)
            _bind(directory, receipt, renumbered)
            _refuses(directory, receipt, reason)
        _bind(directory, receipt, lines)
        calls = receipt["target_entry_observations"]["first_slice"]["calls"]
        identities = holdfast_packet_memory.identities(receipt)
        calls[0]["resume_pc"] += 4
        ensure(holdfast_packet_memory.identities(receipt) != identities, "portable identity ignored the altered call")
        _refuses(directory, receipt, "resume PC")
        calls.reverse()
        _refuses(directory, receipt, "call inventory")


def _rebound() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        receipt, lines = _fixture(directory)
        for old, new, reason in (
            ("X 10 1", "X 10 0", "tagged arena"), ("X 1 1", "X 1 0", "call differs"),
            ("1 0 AB", "1 1 AB", "untagged"), ("1 0 AB", "2 0 AB", "untagged"),
            ("1 0 AB", "1 0 01AB", "untagged"), (f"R {_ARENA + 128:016X}", f"R {_ARENA + 129:016X}", "address"),
            (f"W {_ARENA + 64:016X} 1 0 AB", f"W {_ARENA + 64:016X} 1 0 AC", "source byte"),
            (caller._write(7, 171), caller._write(7, 170), "instruction or effects"),
            ("00008067", "00000013", "image-bound"),
        ):
            changed = "\n".join(lines).replace(old, new, 1).splitlines()
            ensure(changed != lines, f"missing fixture fragment {old}")
            _bind(directory, receipt, changed)
            _refuses(directory, receipt, reason)
        _bind(directory, receipt, lines[:-2])
        _refuses(directory, receipt, "image-bound")
        _bind(directory, receipt, lines, b"SUCCESS\n")
        _refuses(directory, receipt, "stderr")
        _bind(directory, receipt, lines)
        process = receipt["compcert_sail"]["programs"][0]["processes"][-1]
        process["stdout_sha256"] = "f" * 64
        _refuses(directory, receipt, "stream binding")
        process["command"][-1] = "another.elf"
        _refuses(directory, receipt, "process")
        _bind(directory, receipt, lines)
        process["command"][-1] = "/work/first_slice.elf"
        (directory / "first_slice.elf").write_bytes(b"changed")
        _refuses(directory, receipt, "ELF digest")


def _checksum_calls() -> None:
    # Keep the outer call and return unchanged while changing the inner trace.
    with tempfile.TemporaryDirectory() as tmp:
        receipt, lines = _fixture(Path(tmp))
    observed = receipt["target_entry_observations"]["first_slice"]
    position = PACKET_CASES.index("checksum")
    call = observed["calls"][position]
    call.update(input="5601ff0120", before="00" * 8)
    records = trace.normalize_commit(lines)
    entry = [i for i, row in enumerate(records) if row.startswith(f"I {_ENTRY:016X} ")][position]
    bits = caller._data_capability(_STACK, compiler_diff.STACK_BYTES, caller._STACK) - _STACK
    descriptor = caller._write(13, bits + _ARENA - 96, tagged=True)
    setup = _ENTRY + 252
    move = dialect.encode("cincoffsetimm", [13, 2, 88], setup)
    records[4:4] = [f"I {setup:016X} {move:08X}", descriptor]
    entry += 2
    checksum = _ENTRY + 256
    link = caller._DEVELOPMENT_PCC | caller._BACKWARD | (_ENTRY + 64)
    helper: list[str] = []

    def step(pc: int, mnemonic: str, args: list[int], *effects: str) -> None:
        word = dialect.encode(mnemonic, args, pc)
        helper.extend([f"I {pc:016X} {word:08X}", *effects])

    for i in range(8):
        step(_ENTRY + i * 4, "sb", [0, 64 + i, 10], f"W {_ARENA + 64 + i:016X} 1 0 00")
    for i, byte in enumerate(bytes.fromhex(call["input"])[:4]):
        step(_ENTRY + 32 + i * 4, "lbu", [7, 128 + i, 10], f"R {_ARENA + 128 + i:016X} 1 0 {byte:02X}",
             caller._write(7, byte))
    packet = caller._write(11, bits + _ARENA - 96, tagged=True)
    step(_ENTRY + 48, "cmove", [11, 13], packet)
    step(_ENTRY + 52, "addi", [12, 0, 1], caller._write(12, 1))
    step(_ENTRY + 56, "addi", [13, 0, 1], caller._write(13, 1))
    step(_ENTRY + 60, "cjal", [1, checksum], caller._write(1, link, tagged=True))
    step(checksum, "lbu", [7, 132, 10], f"R {_ARENA + 132:016X} 1 0 20", caller._write(7, 32))
    step(checksum + 4, "addi", [10, 0, 123], caller._write(10, 123))
    step(checksum + 8, "cjalr", [0, 1, 0])
    step(_ENTRY + 64, "cmove", [10, 5], caller._write(10, bits + _ARENA, tagged=True))
    step(_ENTRY + 68, "cmove", [1, 6], records[entry - 1])

    def check(segment: list[str]) -> dict[str, int]:
        return holdfast_packet_memory._accesses(
            records[:entry] + segment + records[entry + 8:], observed, _STACK, checksum, check_results=False,
        )[1]

    ensure(check(helper) == {"checksum": 123}, "checksum result must come from the payload, even on mismatch")
    for old, new, diagnostic in (
        (packet, caller._write(11, bits + _ARENA - 88, tagged=True), "arguments"),
        (caller._write(12, 1), caller._write(12, 2), "arguments"),
        (caller._write(13, 1), caller._write(13, 0), "arguments"),
        (caller._write(10, 123), caller._write(10, 255), "wrong byte"),
        (caller._write(1, link, tagged=True), caller._write(1, link), "call differs"),
        ("00008067", "00000013", "return bypassed"),
        (f"R {_ARENA + 132:016X} 1 0 20", f"R {_ARENA + 132:016X} 1 0 21", "instruction or effects"),
        ("\n".join(helper), "\n".join(helper[:2]), "missing or incomplete"),
        ("\n".join(helper[2:4]), f"I {_ENTRY + 4:016X} {helper[0].split()[-1]}\n{helper[1]}", "scrub"),
    ):
        changed = "\n".join(helper).replace(old, new, 1).splitlines()
        ensure(changed != helper, f"inactive checksum control: {old}")
        try:
            check(changed)
        except ValueError as error:
            ensure(diagnostic in str(error), f"unexpected checksum diagnostic: {error}")
        else:
            raise AssertionError(f"accepted altered checksum trace: {diagnostic}")


def _result_history() -> None:
    root = Path(__file__).resolve().parents[2]
    bundle = root / "docs/implementation/retained-evidence/holdfast-q25ba-6827a59-20261221"
    receipt = json.loads(gzip.decompress(read_record(bundle / "qualification.json.gz")))
    ensure("entry_scenarios" in holdfast_packet_memory.identities(receipt), "missing stored result scenarios")
    calls = receipt["target_entry_observations"]["first_slice"]["calls"]

    def refuses(fn: Callable[[], object], reason: str) -> None:
        try:
            fn()
        except ValueError as exc:
            ensure(reason in str(exc), f"unexpected result refusal {exc}")
        else:
            raise AssertionError(f"accepted {reason}")

    for case in calls:
        case["view"]["perm_write"] = 1
        refuses(lambda: holdfast_packet_memory.identities(receipt), "result scenarios")
        case["view"]["perm_write"] = 0

    call = calls[1]
    result, destination, packet = _ARENA - 56, _ARENA - 136, _ARENA - 96
    regs = {11: (1, result), 12: (1, destination), 13: (1, packet)}
    memory: dict[int, int] = {}
    for descriptor, offset, data in ((destination, 64, call["before"]), (packet, 128, call["input"])):
        memory.update(enumerate(struct.pack("<QQQIII", offset, offset, 8, 1, 1, 1), descriptor))
        memory.update(enumerate(bytes.fromhex(data), _ARENA + offset))

    def begin() -> holdfast_packet_memory._Publication:
        return holdfast_packet_memory._Publication.begin(call, regs, _ARENA - 160, _ARENA, memory)

    state = begin()
    for at in (destination + 35, packet + 8, _ARENA + 64, _ARENA + 128):
        memory[at] ^= 1
        refuses(begin, "caller's stores")
        memory[at] ^= 1
    regs[13] = regs[11]
    refuses(begin, "overlap")
    regs[13] = (1, packet)

    def write(address: int, width: int, value: int, *, tag: int = 0, operand: int | None = None) -> None:
        effect = f"W {address:016X} {width} {tag} {value:0{width * 2}X}"
        word = dialect.encode("sw" if width == 4 else "sd", [5, 0, 6], _ENTRY)
        state.access(caller._Step(_ENTRY, word, [effect]), effect.split(),
                     {5: (0, value if operand is None else operand), 6: (1, address)})

    def read(address: int, value: int, width: int = 8) -> None:
        effect = f"R {address:016X} {width} 0 {value:0{width * 2}X}"
        word = dialect.encode("ld" if width == 8 else "lw", [5, 0, 6], _ENTRY)
        state.access(caller._Step(_ENTRY, word, [effect, caller._write(5, value)]), effect.split(), {6: (1, address)})

    def framing() -> None:
        for _ in range(2):
            read(destination + 16, 8)
            read(packet + 16, 8)
        read(destination + 8, 64)
        read(packet + 8, 128)
        read(destination + 16, 8)
        read(packet + 8, 128)
        read(destination + 8, 64)

    refuses(lambda: read(packet + 16, 8), "out of order")
    refuses(lambda: write(result, 4, 1), "out of order")
    refuses(lambda: read(result, 1), "initialized descriptor")
    refuses(lambda: read(packet + 16, 7), "initialized descriptor")
    for control, reason in (
        (lambda: write(packet, 4, 1), "preservation"),
        (lambda: write(result + 52, 4, 0), "preservation"),
        (lambda: write(result, 4, 1, tag=1), "tag"),
        (lambda: write(result, 4, 1, operand=2), "source bytes"),
    ):
        state = begin()
        framing()
        refuses(control, reason)
    state = begin()
    framing()

    def transfer(desc: int, cursor: int, count: int) -> None:
        for _ in range(count):
            read(desc, cursor)
            state.expect(None)

    refuses(lambda: state.expect(None), "out of order")
    transfer(destination, 64, 8)
    transfer(packet, 128, 4)
    read(packet + 16, 8)
    read(destination + 16, 8)
    transfer(packet, 128, 4)
    transfer(destination, 64, 4)
    for base, cursor in ((destination, 64), (packet, 128)):
        read(base, cursor)
        read(base + 8, cursor)
        for at in (24, 28, 32):
            read(base + at, 1, 4)
    refuses(lambda: write(result, 4, 1), "out of order")
    for _ in range(8):
        state.expect(None)
    write(result, 4, 1)
    write(result + 4, 4, 0)
    write(result + 8, 8, 4)
    refuses(lambda: write(result + 16, 8, 68), "out of order")
    read(destination, 64)
    write(result + 16, 8, 68)
    read(destination + 8, 64)
    write(result + 24, 8, 68)
    write(result + 32, 8, 4)
    for at in (24, 28, 32):
        read(destination + at, 1, 4)
        write(result + 16 + at, 4, 1)
    refuses(state.finish, "incomplete")
    write(result + 48, 4, 0)
    state.finish()
    refuses(lambda: write(result + 48, 4, 0), "result store")


def cases() -> list[Case]:
    return [
        Case("holdfast-packet-memory-ordered-calls", _calls),
        Case("holdfast-packet-checksum-calls", _checksum_calls),
        Case("holdfast-packet-ordered-result-publication", _result_history),
        Case("holdfast-packet-memory-rebound-controls", _rebound),
    ]
