# SPDX-License-Identifier: Apache-2.0
"""Controls for [the purecap reader](../../components/storage/README.md#purecap-reader-acceptance)."""

import hashlib
import json
import struct
import tempfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from vos import dialect, storage_resident_join
from vos import storage_integrity_cases as paths
from vos import storage_integrity_pio as pio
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


def _recovery() -> None:
    text, proposal = _fixture()
    lines = []
    for slot, line in enumerate(text.splitlines()[:2]):
        lines.append(line)
        objects = line.split()[4:]
        for cut in (1, 2, 3, 5, 0):
            deleted = cut in (5, 0)
            prefix = f"cut {slot} {cut} {0 if cut else 3} {3 if deleted else 2} 3"
            lines.append(" ".join([prefix, *(objects[:3] if deleted else objects)]))
    lines.append("storage integrity: ok")
    baseline, recovered = paths.campaigns("\n".join(lines), proposal)
    ensure(baseline == paths.cases(text, proposal), "changed baseline")
    for slot in (0, 1):
        prefix = [case for case in recovered if case.slot == slot]
        ensure([case.status for case in prefix] == [0] * 6 + [-2, -3, 0] * 2, "wrong deletion behavior")
        ensure(all(case.output == (b"" if case.status else bytes((7, 0, 4, 3))) for case in prefix),
               "changed recovery reply")
        for i in (6, 9):
            missing, substitution, fallback = prefix[i:i + 3]
            ensure(missing.objects == substitution.objects == fallback.objects
                   and missing.boot == substitution.boot != fallback.boot
                   and substitution.steps == fallback.steps != missing.steps,
                   "fallback did not change only the selected root")
    _refuses(lambda: paths.campaigns("\n".join(lines[:-2]), proposal), "population")
    for i in (1, 2, 3, 4, 5, 7, 8, 9, 10, 11):
        fields = lines[i].split()
        for j in range(1, len(fields)):
            altered = lines.copy()
            changed = fields.copy()
            changed[j] = "99"
            altered[i] = " ".join(changed)
            _refuses(lambda altered=altered: paths.campaigns("\n".join(altered), proposal),
                     "wrong recovered" if j < 6 else "authenticated replies")


def _programs() -> tuple[target.Controller, target.Controller, target.Controller, pio.Transport]:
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
    sender = pio.build(TOOLS.parent / target.PROFILE, target._PIO, paths.cases(*_fixture())[:1])
    switch = target._controller(reader, crypto, 1, sender)
    return switch, reader, crypto, sender


def _observer(case: paths.Case) -> target._Observer:
    switch, reader, crypto, sender = _programs()
    obs = target._Observer(switch, reader, crypto, [case], sender)
    obs.state = "delivered"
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
            _refuses(obs._enter, "expected delivered")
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
    switch, reader, crypto, sender = _programs()
    obs = target._Observer(switch, reader, crypto, [], sender)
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
            target._observe(log, switch, reader, crypto, [], sender)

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


def _sectors() -> None:
    cases = paths.cases(*_fixture())
    profile = TOOLS.parent / target.PROFILE
    sender = pio.build(profile, target._PIO, cases)
    disk = json.loads(sender.profile)["platform"]["blkdev"]
    ensure((disk["base"], disk["block_count"], disk["block_bytes"]) == (sender.device, len(cases), 320),
           "wrong PIO geometry")
    backing = bytes(disk["backing"])
    ensure(len(backing) == len(cases) * 320, "wrong backing size")
    for i, case in enumerate(cases):
        initial = pio.initial(case)
        ensure(initial[:96] == case.row()[:96] and initial[96:paths.REPLY] == bytes(paths.REPLY - 96)
               and initial[paths.REPLY:] == case.row()[paths.REPLY:], "untrusted input present at load")
        sector = backing[i * 320:(i + 1) * 320]
        witness = len(case.steps).to_bytes(4, "little") + b"".join(case.steps)
        ensure(sector[:72] == witness.ljust(72, b"\0"), "wrong witness")
        for j, obj in enumerate(case.objects):
            offset = (72, 244, 296)[j]
            ensure(sector[offset:offset + 4 + len(obj)] == len(obj).to_bytes(4, "little") + obj,
                   "wrong transported object")
    _refuses(lambda: pio.build(profile, target._PIO, cases * 2), "geometry")
    for oversized in (replace(cases[0], objects=(bytes(165),)), replace(cases[0], objects=(b"", bytes(49))),
                      replace(cases[0], objects=(b"", b"", bytes(21))), replace(cases[0], objects=(b"",) * 4),
                      replace(cases[0], steps=(bytes(32),) * 3)):
        _refuses(lambda oversized=oversized: pio.build(profile, target._PIO, [oversized]), "unrepresentable")


def _device_refusals() -> None:
    cases = paths.cases(*_fixture())
    sender = pio.build(TOOLS.parent / target.PROFILE, target._PIO, cases)
    base = sender.device
    count = len(cases)
    geometry = pio.refusal(sender, "geometry")
    timeout = pio.refusal(sender, "timeout")
    disk = json.loads(geometry.profile)["platform"]["blkdev"]
    ensure(disk["block_count"] == count - 1 and len(disk["backing"]) == (count - 1) * pio.SECTOR,
           "invalid geometry control")
    ensure(json.loads(timeout.profile)["platform"]["blkdev"]["read_steps"] > pio.POLL_LIMIT,
           "short timeout control")
    intro = [("R", base, 1), ("R", base + 8, 320)]
    short = [*intro, ("R", base + 16, count - 1)]
    stalled = [*intro, ("R", base + 16, count), ("R", base + 24, 0), ("W", base + 40, 0),
               ("W", base + 48, 1), *([("R", base + 24, 1)] * 64)]
    pio.verify_refusal(short, base, count, "geometry")
    pio.verify_refusal(stalled, base, count, "timeout")
    _refuses(lambda: pio.verify_refusal(stalled[:-1], base, count, "timeout"), "refusal")
    _refuses(lambda: pio.verify_refusal([*short, ("W", base + 40, 0)], base, count, "geometry"), "refusal")
    switch, reader, crypto, _ = _programs()
    obs = target._Observer(switch, reader, crypto, cases, timeout, "timeout")
    obs.registers.update(dict.fromkeys(range(1, 32), (0, 0)))
    obs.state = "pio"
    obs.events = stalled
    obs._visit("return_pio")
    _refuses(lambda: obs._visit("call_reader"), "expected delivered")
    _refuses(lambda: obs._visit("finish"), "x10")
    obs.registers[10] = (0, 91)
    obs._visit("finish")


def _delivery() -> None:
    switch, reader, crypto, sender = _programs()
    cases = paths.cases(*_fixture())[:1]
    obs = target._Observer(switch, reader, crypto, cases, sender)
    base = sender.device
    obs.registers.update(dict.fromkeys(range(1, 32), (0, 0)))
    obs.registers[1] = (1, _data_capability(target._PIO, len(sender.program.text), 10) | target._FORWARD)
    obs.registers[9] = (1, _data_capability(base, pio.APERTURE, 2))
    obs.registers[10] = (1, _data_capability(target._ROWS, pio.STAGING, 2))
    _refuses(lambda: obs._visit("call_reader"), "expected delivered")
    _refuses(lambda: obs._visit("call_pio"), "x10")
    obs.registers[10] = (1, _data_capability(target._ROWS + 128, pio.STAGING, 2))
    obs._visit("call_pio")
    obs._visit("pio")
    obs.registers[10] = (0, 1)
    _refuses(lambda: obs._visit("return_pio"), "x9")
    obs.registers[9] = (0, 0)
    events = [("R", base + 8 * i, value) for i, value in enumerate((1, 320, 1, 0))]
    events += [("W", base + 40, 0), ("W", base + 48, 1), ("R", base + 24, 1),
               ("R", base + 24, 2), ("R", base + 32, 0)]
    sector = bytes(json.loads(sender.profile)["platform"]["blkdev"]["backing"])
    dst = [*range(128, 200, 8), *range(704, 872, 8), *range(1488, 1544, 8), *range(2280, 2304, 8)]
    for i, address in enumerate(dst):
        value = int.from_bytes(sector[8 * i:8 * i + 8], "little")
        events += [("R", base + 256 + i * 8, value), ("W", target._ROWS + address, value)]
    events.append(("W", base + 56, 1))
    for i, (kind, address, value) in enumerate(events):
        for change in ([], [(kind, address + 8, value)], [(kind, address, value ^ 1)]):
            obs.events = events[:i] + change + events[i + 1:]
            if i == 6 and not change:  # Immediate DONE is valid.
                continue
            _refuses(lambda: obs._visit("return_pio"), "integrity transport")
    obs.events = [*events, events[-1]]
    _refuses(lambda: obs._visit("return_pio"), "surplus")
    obs.events = [*events[:6], *([events[6]] * 64), *events[7:]]
    _refuses(lambda: obs._visit("return_pio"), "timeout")
    obs.events = events
    obs._visit("return_pio")
    ensure(obs.state == "delivered" and not obs.events, "incomplete PIO handoff")


def _fences() -> None:
    switch, reader, crypto, sender = _programs()
    obs = target._Observer(switch, reader, crypto, [], sender)
    obs.feed("I", 0, (target._BASE, obs.words[target._BASE]))
    obs.state = "pio"
    obs.pc = target._PIO + 4
    access = sender.device, 8, 0, 1
    _refuses(lambda: obs._memory("R", access), "leading fence")
    obs.last_pc = target._PIO
    _refuses(lambda: obs._memory("R", (sender.device, 8, 1, 1)), "width or tag")
    obs._memory("R", access)
    _refuses(lambda: obs.feed("I", 1, (target._BASE, obs.words[target._BASE])), "trailing fence")
    obs.feed("I", 1, (target._PIO + 8, target.FENCE))
    _refuses(lambda: obs.feed("I", 2, (target._BASE, obs.words[target._BASE])), "return link")
    obs.state = "start"
    _refuses(lambda: obs.feed("I", 3, (target._PIO + 8, target.FENCE)), "outside its activation")
    obs.pc = target._READER
    _refuses(lambda: obs._memory("R", access), "outside sender")
    _refuses(lambda: obs._memory("R", (sender.device + sender.size - 8, 8, 0, 1)), "outside sender")


def _loads() -> None:
    loads = pio.DeviceLoads()
    registers = {13: (1, _data_capability(0x400, 576, 2) + 256)}
    word = dialect.encode("ld", [6, 0, 13], 0)
    _refuses(lambda: loads.retire(word, {}), "untagged")
    loads.retire(word, registers)
    _refuses(lambda: loads.effect("R", (0x508, 8, 0, 123)), "wrong")
    _refuses(lambda: loads.retire(target.FENCE, registers), "missing")
    loads.effect("R", (0x500, 8, 0, 123))
    _refuses(lambda: loads.effect("X", (6, 1, 123)), "result")
    _refuses(lambda: loads.effect("X", (6, 0, 121)), "result")
    loads.effect("X", (6, 0, 123))
    _refuses(lambda: loads.effect("R", (0x500, 8, 0, 123)), "unexpected")
    loads.retire(target.FENCE, registers)


def cases() -> list[Case]:
    return [
        Case("reopened path and selected roots on both volumes", _exports),
        Case("deletion cut exports, publication and fallback selection", _recovery),
        Case("refusals leave payload and length untouched before scrubbing", _output),
        Case("isolated digest exact grants, bytes, result and return", _hashes),
        Case("sentry transfer, register clearance and retired store accounting", _transfer),
        Case("terminal HTIF, private register, stacks and switch frame erasure", _terminal),
        Case("native sector payload and absent ELF witness and objects", _sectors),
        Case("PIO sender grants, handoff and ordered effect controls", _delivery),
        Case("PIO sender exclusive register access and fencing", _fences),
        Case("retired device load, read effect and register destination", _loads),
        Case("device geometry refusal and bounded polling before reader entry", _device_refusals),
    ]
