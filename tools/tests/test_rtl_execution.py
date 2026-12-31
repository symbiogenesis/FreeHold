# SPDX-License-Identifier: Apache-2.0
"""Exercise the independent bus, load and retired-register controls on retained references."""

import gzip
import json
from collections.abc import Callable, Iterator
from dataclasses import replace

from tests.harness import TOOLS, Case, ensure
from vos import (
    asm,
    capability_observer,
    config,
    dialect,
    image,
    receipts,
    retained_evidence,
    rtltrace,
    trace,
)
from vos import rtl_execution as execution


def _observations() -> None:
    program = execution._program(TOOLS.parent, "filtered")
    events: list[str] = []
    for order, group in enumerate(trace.instruction_groups(program.golden)):
        _, pc, word = group[0].split()
        events.append(f"F {pc} {word}")
        if len(group) == 3:
            _, addr, _, tag, bits = group[1].split()
            _, rd, xtag, result = group[2].split()
            events.append(f"L {order} {pc} 0 {addr} {tag}{bits} {rd} {xtag}{result}")
        elif len(group) == 2 and group[1].startswith("W "):
            events.extend((group[1], f"B {group[1].split()[1]}"))
    events.append(f"EXIT {program.tohost:016X}")
    log = "\n".join(events)
    observed = execution._observations(program, log, False)
    frame = rtltrace.carry_normalized_v2(program.golden)
    capability_observer.compare(program.golden, frame, observed)
    replay = f"REPLAY {events[0].split()[1]}"
    retried = "\n".join((events[0], replay, log))
    ensure(execution._observations(program, retried, False) == observed, "matched fetch replay")
    path = next(row for row in events if row.startswith("L "))
    for broken in (log.removeprefix(events[0]), log.removesuffix(events[-1]),
                   log.replace("B ", "F ", 1), log.replace(" 8 1 ", " 8 0 ", 1),
                   log.replace(path, path.replace(" 0 ", " 1 ", 1)),
                   retried.replace(events[0], events[1], 1), f"{events[0]}\n{log}"):
        try:
            execution._observations(program, broken, False)
        except ValueError:
            continue
        raise AssertionError("changed fetch, path or store accepted")

    baseline = execution.Capture(frame, observed)
    first, second = observed
    changed = frame.replace(b"X 13 0 ", b"X 13 1 ", 1)
    wrong = execution.Capture(changed, observed)
    delivery = execution.Capture(changed, [replace(first, delivered=first.memory), second])
    for control, kind, reason in ((wrong, "probe", "write probe"),
                                  (delivery, "delivery", "register delivery")):
        ensure(execution._check_control(program, baseline, control, kind, first.order) == reason,
               "seed diagnosis")
        for invalid in (baseline, replace(control, samples=[second, first])):
            try:
                execution._check_control(program, baseline, invalid, kind, first.order)
            except ValueError:
                continue
            raise AssertionError("missing or misattributed control passed")


def _memory() -> None:
    # A synthetic bus sequence around one device drain. The same granule
    # must forward before publication and come from the bank afterwards.
    fixture = execution._program(TOOLS.parent, "tagged")
    addr = "0000000080008010"
    bitmap = "0000000002200000"
    bits = "C879000080008040"
    mask = "0000000000000100"
    byte = "00000000000000EF"
    seq = [
        [f"W {addr} 8 1 {bits}"],
        [f"R {addr} 8 1 {bits}", f"X 7 1 {bits}"],
        [f"W {bitmap} 8 0 {mask}"],
        [f"R {bitmap} 8 0 {mask}", f"X 7 0 {mask}"],
        [f"R {addr} 8 1 {bits}", f"X 7 0 {bits}"],
        [f"W {addr} 1 0 EF"],
        [f"R {addr} 1 0 EF", "X 7 0 FFFFFFFFFFFFFFEF"],
    ]
    pcs = [f"{0x80000000 + 4 * i:016X}" for i in range(len(seq))]
    golden = [line for pc, group in zip(pcs, seq, strict=True)
              for line in [f"I {pc} 00000013", *group]]
    program = replace(fixture, golden=golden, bitmap=int(bitmap, 16))
    events = [*(f"F {pc} 00000013" for pc in pcs),
              f"W {addr} 8 1 {bits}", f"B {addr}",
              f"L 1 {pcs[1]} 1 {addr} 1{bits} 7 1{bits}",
              f"W {bitmap} 8 0 {mask}", f"M W {bitmap} {mask}", f"D 2 {pcs[2]} {bitmap}", f"B {bitmap}",
              f"M R {bitmap} {mask}", f"L 3 {pcs[3]} 2 {bitmap} 0{mask} 7 0{mask}",
              f"L 4 {pcs[4]} 0 {addr} 1{bits} 7 0{bits}",
              f"W {addr} 1 0 {byte}", f"B {addr}",
              f"L 6 {pcs[6]} 1 {addr} 0{byte} 7 0FFFFFFFFFFFFFFEF", f"EXIT {program.tohost:016X}"]
    log = "\n".join(events)
    wire = rtltrace.carry_normalized_v2(golden)
    samples = execution._observations(program, log, True)
    execution._check_memory(program, execution.Capture(wire, samples))
    ensure([s.source for s in samples] == ["forwarded", "bitmap", "bank", "forwarded"],
           "wrong device drain or response attribution")
    for target, change in (
        (f"M W {bitmap} {mask}", ""),
        (f"D 2 {pcs[2]}", f"D 1 {pcs[1]}"),
        (f"D 2 {pcs[2]} {bitmap}", ""),
        (f"M W {bitmap} {mask}\nD 2 {pcs[2]} {bitmap}", f"D 2 {pcs[2]} {bitmap}\nM W {bitmap} {mask}"),
        (f"M R {bitmap} {mask}", f"M R {bitmap} {bits}"),
        (f"B {bitmap}", f"B {bitmap}\nB {bitmap}"),
        (f"{pcs[4]} 0", f"{pcs[4]} 1"),
        (f"7 0{bits}", f"7 1{bits}"),
        (f"W {addr} 1", f"W {addr} 2"),
        ("0FFFFFFFFFFFFFFEF", f"0{byte}"),
    ):
        try:
            bad = execution._observations(program, log.replace(target, change, 1), True)
            execution._check_memory(program, execution.Capture(wire, bad))
        except ValueError:
            continue
        raise AssertionError(f"changed memory event accepted: {target}")


def _terminal_replies() -> None:
    fixture = execution._program(TOOLS.parent, "tagged")
    address = f"{fixture.tohost:016X}"
    payloads = [0x0101000000000000 | value for value in range(256)]
    golden = []
    bus = []
    for index, word in enumerate([*payloads, 1]):
        instruction = f"{asm.TEXT_BASE + 4 * index:016X} 005FB023"
        write = f"W {address} 8 0 {word:016X}"
        golden.extend((f"I {instruction}", write))
        bus.extend((f"F {instruction}", write, f"B {address}"))
        if word != 1:
            bus.append(f"H {word & 255:02X}")
    bus.append(f"EXIT {address}")
    program = replace(fixture, name="gallina-hello", golden=golden)
    log = "\n".join(bus)
    wire = rtltrace.carry_normalized_v2(golden)
    capture = execution._capture(program, log, wire, False)
    ensure(capture.terminal == bytes(range(256)), "terminal command data")
    execution._client_output(program, capture.terminal)
    for changed in (log.replace("H 00", "H 01"), log.replace("H FF\n", ""),
                    log.replace("H 40", "H 40\nH 40"), log.replace("H 00", "H 000"),
                    log.replace(f"B {address}\nH 00", f"H 00\nB {address}"),
                    log.replace(f"B {address}\nEXIT", f"B {address}\nH 01\nEXIT")):
        try:
            replay = execution._capture(program, changed, wire, False)
            execution._client_output(program, replay.terminal)
        except ValueError:
            continue
        raise AssertionError("incorrect terminal reply accepted")


def _fence_decisions() -> None:
    for pred in range(16):
        for succ in range(16):
            writes = bool({"w", "o"} & {letter for i, letter in enumerate("wroi") if pred >> i & 1})
            reads = bool({"r", "i"} & {letter for i, letter in enumerate("wroi") if succ >> i & 1})
            for fields in (0, 0xF8F80):
                word = (pred << 24) | (succ << 20) | fields | 0x0F
                ensure(execution._drains(word) == (writes and reads), f"ordinary fence {word:x}")
                for mode in range(1, 16):
                    ensure(not execution._drains(word | mode << 28), f"unexpected mode {mode}")
    ensure(execution._drains(0x400F), "temporal fence must always drain")
    for bit in (*range(7, 12), *range(15, 32)):
        ensure(not execution._drains(0x400F | 1 << bit), "reserved temporal fence")
    assembler = asm.Assembler(execution._fence_source(), "fence-stores.s")
    _, symbols, _ = assembler.assemble()
    ensure(symbols["scratch"][1] == symbols["tohost"][1] + 8, "separate tagged granule")


def _fence_replay() -> None:
    path = TOOLS.parent / "docs/implementation/retained-evidence/r1b-fences-20261230/fences.json.gz"
    report = json.loads(gzip.decompress(retained_evidence.read_record(path)))
    budget = config.integer(TOOLS.parent / "model/config/verifiedos.json", "timing", "switch", "c",
                            "fence_t_cycles")
    if budget is None or budget < 3:
        raise AssertionError("missing temporal fence budget")
    memory = (TOOLS.parent / "corpus/memory-model.s").read_text(encoding="utf-8")
    for name, source in (("memory-model", memory), ("fence-stores", execution._fence_source())):
        sections, symbols, entry = asm.Assembler(source, f"{name}.s").assemble()
        bank = report["runs"][f"{name}-bank"]
        frame = ("\n".join(bank["frame"]) + "\n").encode("ascii")
        golden = rtltrace.decode_v2(frame).records
        program = execution.Program(name, image.elf_bytes(sections, symbols, entry),
                                    symbols["tohost"][1], symbols["halt"][1], golden)
        for route, age in (("bank", 0), ("delayed", 8), ("deadline", budget - 2)):
            arm = report["runs"][f"{name}-{route}"]
            wire = ("\n".join(arm["frame"]) + "\n").encode("ascii")
            ensure(trace.CommitDigest(golden).hexdigest() == arm["reference_sha256"], "changed reference")
            ensure(receipts.digest_bytes(program.elf) == arm["elf_sha256"], "changed fence ELF")
            ensure(receipts.digest_bytes(wire) == arm["frame_sha256"], "changed fence frame")
            log = "\n".join(arm["bus"])
            capture = execution._capture(program, log, wire, age != 0)
            execution._check_fences(program, capture, budget, age)
            for index, row in enumerate(capture.timing):
                prefix, suffix = capture.timing[:index], capture.timing[index + 1:]
                identity = row.rsplit(" ", 1)[0]
                changes = [(), (row, row), (f"{identity} 0",)]
                if identity.endswith(" 0000400F"):
                    changes.extend((f"{identity} {budget + delta}",) for delta in (-1, 1))
                elif name == "fence-stores" and age:
                    changes.append((f"{identity} {age + 1}",))
                for change in changes:
                    try:
                        changed = replace(capture, timing=prefix + change + suffix)
                        execution._check_fences(program, changed, budget, age)
                    except ValueError:
                        continue
                    raise AssertionError(f"changed drain accepted at {row!r}")
            if name == "fence-stores":
                rows = arm["bus"]
                for index, row in enumerate(rows):
                    if row.startswith("G "):
                        before = max(i for i in range(index) if rows[i].startswith("B "))
                        after = next(i for i in range(index + 1, len(rows)) if rows[i].startswith("L "))
                        for target in (before, after):
                            moved = rows.copy()
                            moved.insert(target, moved.pop(index))
                            try:
                                execution._capture(program, "\n".join(moved), wire, age != 0)
                            except ValueError:
                                continue
                            raise AssertionError(f"drain moved across {rows[target]!r}")
                        continue
                    if row.startswith("F ") and row.upper().endswith(" 0000400F"):
                        broken = log.replace(row, f"{row}\n{row}", 1)
                    elif row.startswith("L "):
                        fields = row.split()
                        fields[3] = str(1 - int(fields[3]))
                        broken = log.replace(row, " ".join(fields), 1)
                    else:
                        continue
                    try:
                        execution._capture(program, broken, wire, age != 0)
                    except ValueError:
                        continue
                    raise AssertionError(f"changed fetch or forwarding accepted at {row!r}")
        if name == "fence-stores":
            stop = report["fail_stop"]["starve"]
            wire = ("\n".join(stop["frame"]) + "\n").encode("ascii")
            log = "\n".join(stop["bus"])
            prefix_records, pc, events = execution._stop_prefix(program, "starve")
            events.append(f"STOP FENCE {pc} {budget}")
            execution._check_stop(prefix_records, pc, events, log, wire)
            for broken in (log.replace("STOP FENCE", "STOP LATE"), log + "\n" + events[1]):
                try:
                    execution._check_stop(prefix_records, pc, events, broken, wire)
                except ValueError:
                    continue
                raise AssertionError("changed fence timeout accepted")


def _displacements() -> None:
    assembler = asm.Assembler(execution._prediction_source(), "prediction.s")
    assembler.assemble(record_sites=True)
    ensure(set(execution._BRANCHES) <= {site.opcode for site in assembler.sites},
           "absent branch condition")
    for name in (*execution._BRANCHES, "cjal"):
        args = [1] if name == "cjal" else [0, 5]
        limit = (1 << 20) if name == "cjal" else (1 << 12)
        offsets = ([-limit, -4, 0, limit - 2, *(1 << bit for bit in range(1, 20))]
                   if name == "cjal" else range(-limit, limit, 2))
        for offset in offsets:
            target = asm.TEXT_BASE + offset
            word = dialect.encode(name, [*args, target], asm.TEXT_BASE)
            ensure(execution._target(asm.TEXT_BASE, word) == target, "displacement changed")


def _scheduled_grants() -> None:
    program = execution._program(TOOLS.parent, "tagged")
    first, last = "0000000080008000", "000000008000801F"
    bitmap = "0000000002200000"
    period = execution._GRANT_PERIOD
    records = [f"W {first} 8 1 00000000000000A5",
               f"R {first} 8 1 00000000000000A5",
               f"R {first} 8 1 00000000000000A5",
               f"W {last} 1 0 FF",
               f"W {bitmap} 8 0 0000000000000001"]
    golden = [line for i, row in enumerate(records)
              for line in (f"I {0x80000000 + i * 4:016X} 00000013", row)]
    program = replace(program, golden=golden, bitmap=int(bitmap, 16))
    end = 2 * period
    events = [f"S 0 W {first}", f"S {period} R {first}", f"S {period} I {first} FF 1 A5",
              f"S {period + 1} R {first}", f"S {period + 2} W {last}",
              f"S {end} I {first} 80000000 0 FF{'0' * 62}", f"S {end + 1} M {bitmap}"]
    ensure(execution._scheduled_paths(program, 0, events) == {1: True, 2: False},
           "departing codeword must forward on the same edge only")
    for change in (events[:-1], [*events[:2], *events[3:]], [*events[:-2], events[-1]],
                   [*events[:-2], f"S {end} M {bitmap}", events[-2]]):
        try:
            execution._scheduled_paths(program, 0, change)
        except ValueError:
            continue
        raise AssertionError("missing issue, missing grant or early device access accepted")
    for part, replacement in ((1, str(period - 1)), (1, str(period + 1)), (3, last),
                              (4, "FE"), (5, "0"), (6, "A4")):
        changed = list(events)
        fields = changed[2].split()
        fields[part] = replacement
        changed[2] = " ".join(fields)
        try:
            execution._scheduled_paths(program, 0, changed)
        except ValueError:
            continue
        raise AssertionError("changed issue phase, row, byte mask, tags or data accepted")


def _device_effects() -> None:
    program = execution._program(TOOLS.parent, "tagged")
    rows = [(5, 0x1000, 8, "00000000EDFE0DD0"),
            (3, 0x2800014, 4, "0000003C"),
            (4, 0x2900100, 8, "0706050403020100")]
    records: list[str] = []
    observations: list[str] = []
    for index, (path, addr, width, data) in enumerate(rows):
        pc = f"{asm.TEXT_BASE + 4 * index:016X}"
        value = data.zfill(16)
        records.extend((f"I {pc} 00000013", f"R {addr:016X} {width} 0 {data}", f"X 5 0 {value}"))
        observations.extend((f"F {pc} 00000013", f"M R {addr:016X} {value}",
                             f"L {index} {pc} {path} {addr:016X} 0{value} 5 0{value}"))
    backend = ("TX 41", "K 1 0 0706050403020100")
    program = replace(program, golden=records, device_paths={addr: path for path, addr, _, _ in rows},
                      backend=backend)
    log = "\n".join([*observations, *backend, f"EXIT {program.tohost:016X}"])
    observed = execution._observations(program, log, False)
    ensure([sample.source for sample in observed] == ["dtb", "uart", "block"], "wrong load routes")
    for before, after in (("TX 41", "TX 42"), ("K 1 0", "K 1 1"), (backend[1], ""),
                          (backend[0], "TX 41\nTX 41"), (" 5 0000000000001000", " 4 0000000000001000"),
                          ("00000000EDFE0DD0", "00000000EDFE0DD1")):
        try:
            execution._observations(program, log.replace(before, after, 1), False)
        except ValueError:
            continue
        raise AssertionError(f"changed device route or effect accepted: {before}")


def _access_faults() -> None:
    base = (TOOLS.parent / "corpus/cap-trap.s").read_text(encoding="utf-8")
    source, faults = execution._access_fault_source(execution._trap_source(base), 0x2800000, 4096)
    assembler = asm.Assembler(source, "access.s")
    sections, symbols, entry = assembler.assemble()
    records = [row for i, fault in enumerate(faults) for row in (
        f"I {entry + 4 * i:016X} 00000013", f"C 343 {fault.address:016X}", f"T 0 {fault.cause}")]
    program = execution.Program("access", image.elf_bytes(sections, symbols, entry),
                                symbols["tohost"][1], symbols["halt"][1], records, faults=faults)
    expected = ["E R 000000000280001C 4 2", "W 0000000002800014 4 0 0000000000000000",
                "E W 0000000002800014 4 2", "E R 0000000002801000 8 3",
                "W 0000000002801000 8 0 0000000000000000", "E W 0000000002801000 8 3",
                "E R 0000000002801008 8 3", f"EXIT {program.tohost:016X}"]
    ensure(execution._expected_transfers(program, False) == expected, "wrong refused transfer sequence")
    for changed in (records[:-3], records + records[-3:], [*records[:2], "T 0 7", *records[3:]],
                    [records[0], records[4], *records[2:]],
                    [*records[:2], "X 6 0 0000000000000000", *records[2:]],
                    [*records[:5], expected[1], *records[5:]]):
        try:
            execution._expected_transfers(replace(program, golden=changed), False)
        except ValueError:
            continue
        raise AssertionError("missing, changed or effectful access fault accepted")


def _replay(name: str, source: str, date: str = "20261227") -> tuple[execution.Program, list[str], bytes]:
    path = TOOLS.parent / f"docs/implementation/retained-evidence/r1b-{name}-{date}/{name}.json"
    return _replay_arm(name, source, retained_evidence.read_record(path), {})


def _replay_arm(name: str, source: str, report: bytes, devices: dict[int, int]
                ) -> tuple[execution.Program, list[str], bytes]:
    arm = json.loads(report)["runs"][name]
    frame = [str(row) for row in arm["frame"]]
    bus = [str(row) for row in arm["bus"]]
    ensure(frame == arm["frame"] and bus == arm["bus"], "non-text observation")
    wire = ("\n".join(frame) + "\n").encode("ascii")
    golden = rtltrace.decode_v2(wire).records
    ensure(trace.CommitDigest(golden).hexdigest() == arm["reference_sha256"], f"changed {name} path")
    assembler = asm.Assembler(source, f"{name}.s")
    sections, symbols, entry = assembler.assemble()
    halt = "__vos_halt" if name == "gallina-hello" else "halt"
    program = execution.Program(name, image.elf_bytes(sections, symbols, entry),
                                symbols["tohost"][1], symbols[halt][1], golden,
                                device_paths=devices)
    execution._capture(program, "\n".join(bus), wire, False)
    return program, bus, wire


def _client_replay() -> None:
    bundle = TOOLS.parent / "docs/implementation/retained-evidence/r3-scalar-loader-20261231"
    report = gzip.decompress(retained_evidence.read_record(bundle / "report.json.gz"))
    source = (TOOLS.parent / "corpus/gallina-hello.s").read_text(encoding="utf-8")
    program, bus, wire = _replay_arm("gallina-hello", source, report, {})
    capture = execution._capture(program, "\n".join(bus), wire, False)
    execution._check_memory(program, capture)
    execution._client_output(program, capture.terminal)
    client = json.loads(report)["client_output"]
    ensure(capture.terminal.hex() == client["sail_hex"] == client["rtl_hex"], "compiled terminal bytes")
    for mode in ("omit_byte", "change_byte"):
        try:
            execution._client_output(program, bytes.fromhex(client["refused_hex"][mode]))
        except ValueError:
            continue
        raise AssertionError(f"accepted altered terminal observation: {mode}")


def _prediction_replay() -> None:
    program, bus, _ = _replay("prediction", execution._prediction_source())
    log = "\n".join(bus)
    for prefix in ("P ", "A ", "F "):
        event = next(row for row in bus if row.startswith(prefix))
        changed = event[:-1] + ("1" if event[-1] == "0" else "0")
        for replacement in ("", changed, f"{event}\n{event}"):
            try:
                execution._observations(program, log.replace(event, replacement, 1), False)
            except ValueError:
                continue
            raise AssertionError(f"prediction replay accepted changed {event}")


def _trap_replay() -> None:
    source = (TOOLS.parent / "corpus/cap-trap.s").read_text(encoding="utf-8")
    program, bus, wire = _replay("traps", execution._trap_source(source))
    execution._check_traps(program, execution.Capture(wire, []))
    trapped = next(row for row in wire.splitlines() if row.startswith(b"P ") and row.endswith(b" 1 6"))
    wrong_vector = trapped.replace(trapped.split()[3], trapped.split()[2])
    for before, after in ((trapped, wrong_vector), (b"S 31 1", b"S 31 0"), (b"T 0 28", b"T 0 27"),
                          (b"C 343 0000000000000141", b"C 343 0000000000000140"),
                          (b"C 300 0000000000000080", b"C 300 0000000000000000")):
        try:
            execution._check_traps(program, execution.Capture(wire.replace(before, after, 1), []))
        except ValueError:
            continue
        raise AssertionError(f"changed trap effect accepted: {before!r}")
    fetch = next(row for row in bus if row.endswith("30200073"))
    try:
        execution._observations(program, "\n".join(bus).replace(fetch, "", 1), False)
    except ValueError:
        return
    raise AssertionError("missing mret refetch accepted")


def _register_replay() -> None:
    path = TOOLS.parent / "docs/implementation/retained-evidence/r1b-select-20261229/select.json.gz"
    report = gzip.decompress(retained_evidence.read_record(path))
    sources = {
        "cap-select": (TOOLS.parent / "corpus/cap-select.s").read_text(encoding="utf-8"),
        "registers": execution._register_source(),
    }
    moves = {dialect.TABLE[op].word: op for op in ("cmovz", "cmovn")}
    clear = dialect.TABLE["cclear"]
    arms = json.loads(report)["runs"]
    for name, source in sources.items():
        program, _, wire = _replay_arm(name, source, report, {})
        ensure(receipts.digest_bytes(program.elf) == arms[name]["elf_sha256"], f"changed {name} ELF")
        ensure(receipts.digest_bytes(wire) == arms[name]["frame_sha256"], f"changed {name} frame")
        execution._check_memory(program, execution.Capture(wire, []))
        registers = {0: "0 0000000000000000"}
        moved: set[tuple[str, bool]] = set()
        masks: set[tuple[int, int]] = set()
        for head, *effects in trace.instruction_groups(program.golden):
            word = int(head.split()[2], 16)
            if (op := moves.get(word & dialect.TABLE["cmovz"].mask)) is not None:
                rd, rs1, rs2 = (word >> bit & 31 for bit in (7, 15, 20))
                zero = int(registers[rs2].split()[1], 16) == 0
                taken = zero == (op == "cmovz")
                expected = [f"X {rd} {registers[rs1]}"] if taken and rd else []
                ensure(effects == expected, f"{name}: incorrect {op} whole-register selection")
                if rd:
                    moved.add((op, taken))
            if word & clear.mask == clear.word:
                half = word >> 24 & 1
                mask = (word >> 20 & 15) << 12 | (word >> 25) << 5 | word >> 7 & 31
                masks.add((half, mask))
                targets = [half * 16 + i for i in range(16) if mask >> i & 1]
                ensure(effects == [f"X {i} {registers[0]}" for i in targets if i], "incorrect masked writes")
            for row in effects:
                if row.startswith("X "):
                    _, destination, value = row.split(maxsplit=2)
                    ensure(destination != "0", "wrote the zero register")
                    registers[int(destination)] = value
        ensure(moved == {(op, taken) for op in moves.values() for taken in (False, True)}, "missing move arm")
        if name == "registers":
            expected_masks = {0, 0x5555, 0xaaaa, 0xffff, *(1 << i for i in range(16))}
            ensure(masks == {(h, m) for h in (0, 1) for m in expected_masks}, "incomplete mask sweep")


def _csr_replay() -> None:
    path = TOOLS.parent / "docs/implementation/retained-evidence/r1b-csr-20261229/csr.json.gz"
    report = gzip.decompress(retained_evidence.read_record(path))
    sources = {
        "zicond-csr": (TOOLS.parent / "corpus/zicond-csr.s").read_text(encoding="utf-8"),
        "csr": execution._csr_source(),
        "identifiers": execution._identifier_source(),
    }
    arms = json.loads(report)["runs"]
    for name, source in sources.items():
        program, _, wire = _replay_arm(name, source, report, {})
        arm = arms[name]
        ensure(receipts.digest_bytes(program.elf) == arm["elf_sha256"], f"changed {name} ELF")
        ensure(receipts.digest_bytes(wire) == arm["frame_sha256"], f"changed {name} frame")
        check = execution._check_traps if name == "identifiers" else execution._check_memory
        check(program, execution.Capture(wire, []))
        # Select the first instance of each observed effect, including the
        # special-register writes that precede the integer results.
        selected: set[tuple[bytes, bytes]] = set()
        for line in wire.splitlines():
            if not line.startswith(b"D "):
                continue
            kind, index = line.split()[3:5]
            if kind not in (b"C", b"S", b"X", b"T") or (kind, index) in selected:
                continue
            selected.add((kind, index))
            changed = line[:-1] + (b"0" if line.endswith(b"1") else b"1")
            try:
                check(program, execution.Capture(wire.replace(line, changed, 1), []))
            except ValueError:
                continue
            raise AssertionError(f"{name}: changed effect accepted: {line!r}")
        if name == "csr":
            observed = {int(index, 16) for kind, index in selected if kind == b"C"}
            ensure(observed == {0x300, 0x301, 0x304, 0x305, *range(0x340, 0x345)}, "missing machine CSR")
            ensure({(b"S", b"28"), (b"S", b"31")} <= selected, "missing capability update")
            status = [int(row.split()[-1], 16) for row in program.golden if row.startswith("C 300 ")]
            ensure(status[-4:] == [0x88, 0x288, 0x488, 0x8000000000000688], "incorrect VS or SD")
        if name == "identifiers":
            # Preserve frame/reference agreement while reinstating the wrong
            # priority on a read-only write from a restricted caller.
            prefix, match, suffix = wire.rpartition(b" T 0 2\n")
            ensure(bool(match), "missing read-only fault")
            wrong = prefix + b" T 0 28\n" + suffix
            altered = replace(program, golden=rtltrace.decode_v2(wrong).records)
            try:
                check(altered, execution.Capture(wrong, []))
            except ValueError as error:
                ensure("unexpected trap population" in str(error), "wrong fault-priority diagnosis")
            else:
                raise AssertionError("wrong CSR exception priority accepted")


def _timer_replay() -> None:
    compare = 0x02004000
    path = TOOLS.parent / "docs/implementation/retained-evidence/r1b-timer-20261229/timer.json.gz"
    report = gzip.decompress(retained_evidence.read_record(path))
    program, bus, wire = _replay_arm("timer", execution._timer_source(compare), report, {compare: 6})
    execution._check_timer(program, execution.Capture(wire, []))
    timer = next(row for row in wire.splitlines() if row.startswith(b"P ") and row.endswith(b" 1 7"))
    pc = timer.split()[2]
    for before, after in ((timer, timer.replace(timer.split()[3], pc)),
                          (timer, timer.replace(b" 00000000 ", b" 00000013 ")),
                          (b"T 1 7", b"T 0 7"),
                          (b"C 304 0000000000000080", b"C 304 0000000000000000"),
                          (b"C 344 0000000000000080", b"C 344 0000000000000000"),
                          (b"C 342 8000000000000007", b"C 342 0000000000000007")):
        try:
            execution._check_timer(program, execution.Capture(wire.replace(before, after, 1), []))
        except ValueError:
            continue
        raise AssertionError(f"changed timer effect accepted: {before!r}")
    for prefix in (f"F {pc.decode('ascii')}", "M W ", "D "):
        row = next(event for event in bus if event.upper().startswith(prefix))
        try:
            execution._observations(program, "\n".join(bus).replace(row, "", 1), False)
        except ValueError:
            continue
        raise AssertionError(f"missing timer observation accepted: {row}")


def _timing_controls(capture: execution.Capture, check: Callable[[execution.Capture], object]) -> None:
    for index, row in enumerate(capture.timing):
        prefix, suffix = capture.timing[:index], capture.timing[index + 1:]
        for changed in ((), (row, row), (row.rsplit(" ", 1)[0] + " 0",),
                        (f"Q {row.split()[1]} 0 {row.split()[-1]}",)):
            try:
                check(replace(capture, timing=prefix + changed + suffix))
            except ValueError:
                continue
            raise AssertionError(f"changed timing accepted at {row!r}")


def _wakeup_replay() -> None:
    clint = 0x02000000
    path = TOOLS.parent / "docs/implementation/retained-evidence/r1b-wakeup-20261229/wakeup.json.gz"
    report = gzip.decompress(retained_evidence.read_record(path))
    program, bus, wire = _replay_arm("wakeup", execution._wakeup_source(clint), report,
                                     {clint + 0x4000: 6, clint + 0xbff8: 6})
    arm = json.loads(report)["runs"]["wakeup"]
    ensure(receipts.digest_bytes(program.elf) == arm["elf_sha256"], "changed wakeup ELF")
    ensure(receipts.digest_bytes(wire) == arm["frame_sha256"], "changed wakeup frame")
    timing = tuple(row for row in bus if row.startswith("Q "))
    capture = execution.Capture(wire, [], timing)
    delays = execution._check_wakeup(program, capture)
    ensure(len(delays) == 4 and all(0 < t < h for t, h in delays), "missing wakeup observations")
    _timing_controls(capture, lambda changed: execution._check_wakeup(program, changed))
    for packet in wire.splitlines():
        if not packet.startswith(b"P ") or not packet.endswith(b" 1 7"):
            continue
        fields = packet.split()
        for changed in (packet.replace(fields[3], fields[2]), packet.replace(fields[2], fields[3])):
            try:
                execution._check_wakeup(program, replace(capture, wire=wire.replace(packet, changed, 1)))
            except ValueError:
                continue
            raise AssertionError(f"changed wakeup transfer accepted at {packet!r}")


_RESPONSE_REPORT = TOOLS.parent / "docs/implementation/retained-evidence/r1b-responses-20261230/responses.json.gz"


def _counter_replay() -> None:
    report = gzip.decompress(retained_evidence.read_record(_RESPONSE_REPORT))
    program, _, wire = _replay_arm("counters", execution._counter_source(), report, {})
    arm = json.loads(report)["runs"]["counters"]
    ensure(receipts.digest_bytes(program.elf) == arm["elf_sha256"], "changed counter workload ELF")
    ensure(receipts.digest_bytes(wire) == arm["frame_sha256"], "changed counter frame")
    execution._check_traps(program, execution.Capture(wire, []))
    # Check the ranges independently of the workload generator and assembler.
    addresses = {0x106, 0x306, 0x606, 0x320, *range(0x323, 0x340), *range(0x723, 0x740), *range(0xb00, 0xb20),
                 *range(0xb80, 0xba0), *range(0xc00, 0xc20), *range(0xc80, 0xca0)}
    words = [int(row.split()[4], 16) for row in wire.splitlines() if row.startswith(b"P ") and row.endswith(b" 1 6")]
    ensure(len(words) == len(addresses) * 2 and
           set(words) == {addr << 20 | op for addr in addresses for op in (0x2373, 0x29373)},
           "missing counter read or write")
    for old, new in ((b" T 0 2\n", b" T 0 28\n"), (b" B0002373 ", b" B0102373 ")):
        changed = wire.replace(old, new, 1)
        # A changed word or cause must fail even if compared with itself.
        same = replace(program, golden=rtltrace.decode_v2(changed).records)
        try:
            execution._check_traps(same, execution.Capture(changed, []))
        except ValueError:
            continue
        raise AssertionError(f"changed counter trial accepted at {old!r}")


def _timer_sweep(name: str, report: bytes, clint: int, source: str, faults: tuple[execution.AccessFault, ...] = ()
                 ) -> Iterator[tuple[int, execution.Program, execution.Capture]]:
    result = json.loads(gzip.decompress(report))
    if faults:
        ensure(result["timer_controls"] == {"drop_pending": "bad timer transition during access fault"},
               "missing pending-bit control")
    runs = result["runs"]
    assembler = asm.Assembler(source, f"{name}.s")
    sections, symbols, entry = assembler.assemble()
    elf = image.elf_bytes(sections, symbols, entry)
    golden = rtltrace.decode_v2(("\n".join(runs[f"{name}-0"]["frame"]) + "\n").encode("ascii")).records
    trace_hash = trace.CommitDigest(golden).hexdigest()
    program = execution.Program(name, elf, symbols["tohost"][1], symbols["halt"][1], golden,
                                device_paths={clint + 0x4000: 6, clint + 0xbff8: 6}, faults=faults)
    for phase in range(execution._GRANT_PERIOD):
        arm = runs[f"{name}-{phase}"]
        wire = ("\n".join(arm["frame"]) + "\n").encode("ascii")
        ensure(trace_hash == arm["reference_sha256"] and receipts.digest_bytes(elf) == arm["elf_sha256"] and
               receipts.digest_bytes(wire) == arm["frame_sha256"], "timer workload drift")
        yield phase, program, execution._capture(program, "\n".join(arm["bus"]), wire, False)


def _response_replay() -> None:
    clint = 0x02000000
    source = execution._wakeup_source(clint, responses=True)
    stalls = set()
    for phase, program, capture in _timer_sweep("responses", retained_evidence.read_record(_RESPONSE_REPORT),
                                                clint, source):
        delays = execution._check_responses(program, capture, clint, phase)
        stalls.update(reply for reply, _, _ in delays)
        if phase == 0:
            _timing_controls(capture, lambda changed, p=program: execution._check_responses(p, changed, clint, 0))
            try:
                execution._check_responses(program, capture, clint, 1)
            except ValueError:
                continue
            raise AssertionError("changed response phase accepted")
    ensure(stalls == set(range(execution._GRANT_PERIOD)), "missing response stalls")


def _timer_fault_replay() -> None:
    clint = 0x02000000
    source, faults = execution._timer_fault_source(clint, 0x02800000, 4096)
    ensure([(fault.cause, fault.response) for fault in faults] == [(5, 2), (7, 2), (5, 3), (7, 3), (5, 3)] * 2,
           "incomplete access fault population")
    path = TOOLS.parent / "docs/implementation/retained-evidence/r1b-timer-faults-20261231/faults.json.gz"
    report = retained_evidence.read_record(path)
    for delay, program, capture in _timer_sweep("timer-faults", report, clint, source, faults):
        delays = execution._check_timer_faults(program, capture, clint, delay)
        ensure([reply for reply, _, _, _ in delays] == [delay] * len(faults), "missed error stall length")
        if delay:
            continue
        _timing_controls(capture, lambda changed, p=program: execution._check_timer_faults(p, changed, clint, 0))
        try:
            execution._check_timer_faults(program, capture, clint, 1)
        except ValueError:
            pass
        else:
            raise AssertionError("incorrect reply delay accepted")
        for old, new in ((b" T 0 5\n", b" T 1 7\n"), (b" T 0 7\n", b" T 1 7\n"),
                         (b" T 1 7\n", b" T 0 7\n"), (b" 1 C 300 0000000000000000", b" 1 C 300 0000000000000080"),
                         (b"C 343 000000000280001C", b"C 343 0000000002800014")):
            # Keep reference and frame agreement while violating the independent fault contract.
            changed = capture.wire.replace(old, new, 1)
            ensure(changed != capture.wire, f"unexercised fault control {old!r}")
            altered = replace(program, golden=rtltrace.decode_v2(changed).records)
            try:
                execution._check_timer_faults(altered, replace(capture, wire=changed), clint, 0)
            except ValueError:
                continue
            raise AssertionError(f"accepted altered fault precedence or state {old!r}")


def _authority_replay() -> None:
    base = (TOOLS.parent / "corpus/cap-trap.s").read_text(encoding="utf-8")
    source = execution._authority_source(execution._trap_source(base))
    program, bus, wire = _replay("authority", source, "20261228")
    execution._check_traps(program, execution.Capture(wire, []))
    read_pcc = dialect.encode("cspecialrw", [15, dialect.SCRS["pcc"], 0], 0)
    first = next(line for line in bus if line.upper().endswith(f" {read_pcc:08X}"))
    ensure(bus.count(first) == 2, "missing redirected fetch under restricted authority")
    bus.remove(first)
    try:
        execution._observations(program, "\n".join(bus), False)
    except ValueError:
        pass
    else:
        raise AssertionError("missing indirect transfer refetch accepted")
    # Alter each grant and the saved caller as observed inside the handler.
    # Include both an untagged MTDC write and the misaligned sentry read.
    for before, after in ((b"S 28 1", b"S 28 0"), (b"S 29 1", b"S 29 0"),
                          (b"S 29 0", b"S 29 1"), (b"X 17 1", b"X 17 0"),
                          (b"X 18 1", b"X 18 0"), (b"X 19 1", b"X 19 0"),
                          (b"X 14 0", b"X 14 1")):
        changed = wire.replace(before, after, 1)
        ensure(changed != wire, f"authority probe missed {before!r}")
        try:
            execution._check_traps(program, execution.Capture(changed, []))
        except ValueError:
            continue
        raise AssertionError(f"changed trap authority accepted: {before!r}")


def _fail_stop() -> None:
    tagged = execution._program(TOOLS.parent, "tagged")
    source = execution._trap_source((TOOLS.parent / "corpus/cap-trap.s").read_text(encoding="utf-8"))
    traps, _, _ = _replay("traps", source)
    for program, mode in ((tagged, "late"), (traps, "nested")):
        prefix, pc, expected = execution._stop_prefix(program, mode)
        if mode == "nested":
            ensure(prefix[-1] == "T 0 28" and not expected, "wrong first trap")
            expected = [f"STOP NESTED {pc} 0000000000100290"]
        else:
            ensure(expected[0] == prefix[-1] and expected[0].startswith("W "), "missing buffered write")
        log = "\n".join(expected)
        wire = rtltrace.carry_normalized_v2(prefix)
        # The transport helper repeats the last PC when input ends.
        lines = wire.decode("ascii").splitlines()
        last = max(i for i, line in enumerate(lines) if line.startswith("P "))
        fields = lines[last].split()
        fields[3] = pc
        lines[last] = " ".join(fields)
        fixed = ("\n".join(lines) + "\n").encode("ascii")
        execution._check_stop(prefix, pc, expected, log, fixed)
        for events, frame in ((log, wire), (log, rtltrace.carry_normalized_v2(program.golden)),
                              (log, fixed.replace(b" 0000000000000000\n", b" 0000000000000001\n", 1)),
                              ("", fixed), (log + "\nB 0000000080008010", fixed),
                              (log.replace("STOP", "FAULT"), fixed)):
            try:
                execution._check_stop(prefix, pc, expected, events, frame)
            except ValueError:
                continue
            raise AssertionError(f"{mode} control accepted altered stop evidence")


def cases() -> list[Case]:
    return [Case("observed-bus-and-load-controls", _observations),
            Case("terminal-replies-and-exit", _terminal_replies),
            Case("compiled-client-replay", _client_replay),
            Case("ordinary-and-temporal-fence-decisions", _fence_decisions),
            Case("fence-delays-and-starvation", _fence_replay),
            Case("static-prediction-displacements", _displacements),
            Case("static-prediction-replay", _prediction_replay),
            Case("synchronous-trap-replay", _trap_replay),
            Case("machine-csr-replay", _csr_replay),
            Case("masked-register-replay", _register_replay),
            Case("deferred-timer-replay", _timer_replay),
            Case("ordinary-and-waiting-timer-replay", _wakeup_replay),
            Case("counter-omission-replay", _counter_replay),
            Case("timer-response-phase-replay", _response_replay),
            Case("timer-fault-delay-replay", _timer_fault_replay),
            Case("machine-trap-capability-replay", _authority_replay),
            Case("late-store-and-nested-fail-stop", _fail_stop),
            Case("device-access-faults", _access_faults),
            Case("scheduled-issue-grants", _scheduled_grants),
            Case("live-device-paths-and-effects", _device_effects),
            Case("device-drain-and-narrow-readback", _memory)]
