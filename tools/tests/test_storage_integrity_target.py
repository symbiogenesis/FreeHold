# SPDX-License-Identifier: Apache-2.0
"""Controls for [the purecap reader](../../components/storage/README.md#purecap-reader-acceptance)."""

import hashlib
import struct
import tempfile
from collections.abc import Callable
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from vos import dialect, storage_resident_join
from vos import storage_integrity_cases as paths
from vos import storage_integrity_target as target
from vos.holdfast_packet_caller import _data_capability


def _refuses(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except ValueError as error:
        ensure(reason in str(error), f"wrong diagnostic: {error}")
    else:
        raise AssertionError(f"accepted {reason}")


def _fixture() -> tuple[str, bytes]:
    def digest(data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    proposal = paths._proposal(b"test reader", b"profile")
    leaf = b"VOSTXOB1" + struct.pack("<II", 4, 0) + b"\x07\0\x04\x03"
    parent = b"VOSTXOB1" + struct.pack("<II", 0, 1) + digest(leaf)
    update = b"VOSTXOB1" + struct.pack("<II", 112, 1) + proposal[:112] + digest(parent)
    other = b"VOSTXOB1" + struct.pack("<II", 1, 0) + b"*"
    data = " ".join(value.hex() for value in
                    (digest(update), digest(parent), digest(leaf), parent, leaf, other, update))
    return f"0 {data}\n1 {data}\nstorage integrity: ok\n", proposal


def _exports() -> None:
    text, proposal = _fixture()
    cases = paths.cases(text, proposal)
    ensure({c.slot for c in cases} == {0, 1}, "missing native volume")
    names = [c.name for c in cases if c.slot == 0]
    ensure(names == [c.name for c in cases if c.slot == 1] and names[0] == "committed"
           and names[-1] == "fallback", "different handoff cases")
    for case in cases:
        row = case.row()
        ensure(len(row) == paths.STRIDE and row[:32] == case.boot and row[32:64] == case.target,
               "policy grant drift")
        ensure(row[paths.REPLY:paths.REPLY + 264] == b"\xa5" * 264, "unpoisoned output")
        ensure(struct.unpack_from("<I", row, paths.WITNESS) == (len(case.steps),), "witness length")
        for i, obj in enumerate(case.objects):
            offset = paths.OBJECTS + 788 * i
            ensure(row[offset:offset + 4 + len(obj)] == len(obj).to_bytes(4, "little") + obj, "object drift")
    lines = text.splitlines()
    _refuses(lambda: paths.cases("\n".join(lines[1:]), proposal), "incomplete")
    _refuses(lambda: paths.cases(text.replace("\n1 ", "\n0 "), proposal), "volume")
    for index in range(1, 8):
        fields = lines[1].split()
        fields[index] = bytes(len(fields[index]) // 2).hex()
        altered = "\n".join((lines[0], " ".join(fields), lines[2]))
        _refuses(lambda altered=altered: paths.cases(altered, proposal), "disagree")
    _refuses(lambda: paths.cases(text, bytes(len(proposal))), "disagree")


def _programs() -> tuple[target.Controller, target.Controller, target.Controller]:
    raw = """.text
integrity_target:
 cjal cra, vos_storage_integrity_read_entry
 ret
vos_storage_integrity_read_entry:
 cjal cra, vos_sha256
 ret
.globl vos_sha256
vos_sha256:
 stub
"""
    imports = (TOOLS.parent / target._IMPORT).read_text(encoding="utf-8")
    reader = target._reader(raw, imports)
    ensure("stub" not in reader.source, "refusing stub survived")
    _refuses(lambda: target._reader(raw.replace(" cjal", " call"), imports), "imports")
    _refuses(lambda: target._reader(raw + ".globl extra\n", imports), "imports")
    crypto = storage_resident_join._assemble(".text\n_start:\nvos_sha256:\n ret\n", target._CRYPTO)
    switch = target._controller(reader, crypto, 1)
    return switch, reader, crypto


def _observer(case: paths.Case) -> target._Observer:
    switch, reader, crypto = _programs()
    obs = target._Observer(switch, reader, crypto, [case])
    for reg, (offset, size, mask) in target._CALLS.items():
        obs.registers[reg] = 1, _data_capability(target._ROWS + offset, size, 1 if mask == 2 else 2)
    for reg, scalar in ((12, case.depth), (15, len(case.objects)), (17, case.capacity)):
        obs.registers[reg] = 0, scalar
    return obs


def _output() -> None:
    case = next(c for c in paths.cases(*_fixture()) if c.name == "depth")
    changed = _observer(case)
    changed.registers[10] = changed.registers[11]
    _refuses(changed._enter, "x10")
    for bad in (None, 0, 8):
        obs = _observer(case)
        obs._enter()
        obs._visit("vos_storage_integrity_read_entry")
        obs.pc = target._READER
        obs.registers[10] = 0, case.status % (1 << 64)
        if bad is not None:
            # Writing even the sentinel value leaks an effect on refusal.
            obs._memory("W", (target._ROWS + paths.REPLY + bad, 1, 0, 0xa5))
            _refuses(lambda obs=obs: obs._visit("return_reader"), "output stores")
        else:
            obs._visit("return_reader")
            _refuses(obs._enter, "expected start")
            obs.pc = next(pc for pc, name in obs.labels.items() if name == "clear_reader")
            _refuses(lambda obs=obs: obs._memory("W", (target._RSTACK, 8, 1, 0)), "scrub")
            _refuses(lambda obs=obs: obs._memory("W", (target._RSTACK + 8, 8, 0, 0)), "scrub")


def _hashes() -> None:
    case = paths.cases(*_fixture())[0]
    message = case.objects[0]
    start, end = target._RSTACK + 64, target._RSTACK + 512
    obs = _observer(case)
    obs._enter()
    obs._visit("vos_storage_integrity_read_entry")
    obs.registers.update({10: (1, _data_capability(start, len(message), 1)), 11: (0, len(message)),
                          12: (1, _data_capability(start, 32, 2))})
    _refuses(obs._hash, "overlapping")
    obs.registers[12] = 1, _data_capability(end, 32, 1)
    _refuses(obs._hash, "x12")
    obs.registers[12] = 1, _data_capability(end, 32, 2)
    obs._hash()
    obs.pc = target._CRYPTO
    _refuses(lambda: obs._memory("R", (start + 1, 1, 0, 0)), "SHA access")
    for i, value in enumerate(message):
        obs._memory("R", (start + i, 1, 0, value))
    for i, value in enumerate(hashlib.sha256(message).digest()):
        obs._memory("W", (end + i, 1, 0, value))
    obs.registers[10] = 0, 1
    for data in (obs.message, obs.digest):
        data[0] ^= 1
        _refuses(lambda: obs._visit("return_sha"), "input or digest")
        data[0] ^= 1
    obs._visit("return_sha")
    _refuses(lambda: obs._visit("resume"), "expected resume")


def _transfer() -> None:
    case = paths.cases(*_fixture())[0]
    obs = _observer(case)
    base = target._BASE
    obs.feed("I", 0, (base, obs.words[base]))
    start, size, _, stack, last = obs.entries["call_reader"]
    for i in (*range(3, 10), *range(last + 1, 32)):
        obs.registers[i] = (0, 0)
    obs.registers[1] = 1, _data_capability(start, size, 10) | target._FORWARD
    obs.registers[2] = 1, _data_capability(stack, target._STACK, 9) + target._STACK
    obs.registers[31] = 1, _data_capability(target._PRIVATE, 512, 9)
    _refuses(lambda: obs._visit("call_reader"), "x31")
    obs.registers[31] = (0, 0)
    obs._visit("call_reader")
    _refuses(lambda: obs.feed("I", 1, (start, obs.words[start])), "x1")

    # Suppressing the write record of a retired store must not hide it.
    obs = _observer(case)
    obs.feed("I", 0, (base, obs.words[base]))
    obs._enter()
    obs._visit("vos_storage_integrity_read_entry")
    site = start + 128
    word = dialect.encode("sb", [0, 0, 16], site)
    obs.words[site] = word
    obs.feed("I", 1, (site, word))
    _refuses(lambda: obs.feed("I", 2, (site, word)), "missing retired")
    address = target._ROWS + paths.REPLY
    _refuses(lambda: obs.feed("W", None, (address + 1, 1, 0, 0)), "differs from instruction")
    obs.feed("W", None, (address, 1, 0, 0))
    _refuses(lambda: obs.feed("W", None, (address, 1, 0, 0)), "differs from instruction")


def _terminal() -> None:
    switch, reader, crypto = _programs()
    obs = target._Observer(switch, reader, crypto, [])
    records = [f"I 0 {target._BASE:016X} {obs.words[target._BASE]:08X}", "X 10 0 0000000000000000"]
    order = 0
    for line in target._terminal_records(switch, obs, None):
        if line.startswith("I "):
            order += 1
            records.append(f"I {order} {line[2:]}")
        else:
            records.append(line)
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / "trace.log"

        def check(lines: list[str]) -> None:
            log.write_text("\n".join(lines), encoding="utf-8")
            target._observe(log, switch, reader, crypto, [])

        check(records)
        _refuses(lambda: check(records[:-1]), "incomplete")
        _refuses(lambda: check([*records, records[-1]]), "cleanup")
        for target_store in ("S 29 0 0000000000000000",
                             *(f"W {base:016X} 8 0 0000000000000000" for base in
                               (target._RSTACK, target._CSTACK, target._PRIVATE))):
            ensure(records.count(target_store) == 1, "missing terminal erasure")
            altered = records.copy()
            altered.remove(target_store)
            _refuses(lambda altered=altered: check(altered), "cleanup")


def cases() -> list[Case]:
    return [
        Case("reopened path and selected roots on both volumes", _exports),
        Case("refusals leave payload and length untouched before scrubbing", _output),
        Case("isolated digest exact grants, bytes, result and return", _hashes),
        Case("sentry transfer, register clearance and retired store accounting", _transfer),
        Case("terminal HTIF, private register, stacks and switch frame erasure", _terminal),
    ]
