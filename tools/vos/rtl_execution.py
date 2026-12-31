# SPDX-License-Identifier: Apache-2.0
"""[First capability comparison](../../docs/assurance/rtl-cosimulation-harness.md#first-capability-comparison)."""

import json
import subprocess
import tempfile
from collections import deque
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field, replace
from itertools import pairwise, zip_longest
from pathlib import Path

from vos import (
    asm,
    block_authority,
    bmc_vectors,
    boot,
    capability_observer,
    capability_traffic,
    config,
    dialect,
    differential,
    env,
    image,
    io_compare,
    jsonutil,
    receipts,
    retained_evidence,
    rtl_boot,
    rtl_boot_port,
    rtltrace,
    trace,
)

_CAPTURE = "docs/implementation/retained-evidence/r2-capability-observer-wfi-20261228"


@dataclass(frozen=True)
class AccessFault:
    instruction: str
    address: int
    width: int
    cause: int
    response: int


@dataclass(frozen=True)
class Program:
    name: str
    elf: bytes
    tohost: int
    halt: int
    golden: list[str]
    bitmap: int | None = None
    device_paths: dict[int, int] = field(default_factory=dict)
    devices: bytes = b""
    backend: tuple[str, ...] = ()
    faults: tuple[AccessFault, ...] = ()


def _program(root: Path, name: str) -> Program:
    """Reproduce the exact executable and check the retained Sail path before using it."""
    bundle = root / _CAPTURE
    report = json.loads(retained_evidence.read_record(bundle / "report.json"),
                        object_pairs_hook=jsonutil.unique_object)
    if report["version"] != 2 or report["pairs"] != 2 or report["rtl_executed"] is not False:
        raise ValueError("unexpected reference campaign")
    for rel in ("model/config/verifiedos.json", "corpus/manifest.json",
                "corpus/cap-memory.s", "corpus/cap-revoke.s"):
        if receipts.digest(root / rel) != report["input"][Path(rel).name]:
            raise ValueError(f"{rel}: changed reference input")
    workload = capability_traffic.Workload(report["pairs"], name == "filtered")
    adjacent = name == "adjacent"
    source = (capability_observer.adjacent_source((root / "corpus/cap-memory.s").read_text(encoding="utf-8"))
              if adjacent else workload.source())
    assembler = asm.Assembler(source, f"{name}.s")
    sections, symbols, entry = assembler.assemble(record_sites=True)
    elf = image.elf_bytes(sections, symbols, entry)
    arm = report["arms"][name]
    if arm["input"] != {f"{name}.s": receipts.digest_bytes(source.encode()),
                        f"{name}.elf": receipts.digest_bytes(elf)}:
        raise ValueError(f"{name}: changed source or ELF")
    captured = retained_evidence.read_record(bundle / f"{name}.trace")
    golden = captured.decode("ascii").splitlines()
    if receipts.digest_bytes(captured) != arm["trace_sha256"] or len(golden) != arm["trace_records"]:
        raise ValueError(f"{name}: changed Sail trace")
    capability_observer.check_path(golden, assembler.sites, symbols, adjacent=adjacent)
    if not adjacent:
        workload.check(golden, assembler.sites, symbols)
    return Program(name, elf, symbols["tohost"][1], symbols["halt"][1], golden)


def _install(program: Program, case: Path) -> None:
    """Send complete ELF loads, little endian, to the bootstrap AXI master."""
    elf = image.read_fixed_loads(program.elf)
    (case / f"{program.name}.elf").write_bytes(program.elf)
    rtl_boot_port.write_image(case / "image.txt", elf.entry, program.tohost, elf.segments)
    if program.devices:
        with (case / "devices.txt").open("w", encoding="ascii") as stream:
            for i in range(0, len(program.devices), 8):
                print(program.devices[i:i + 8][::-1].hex(), file=stream)


_BRANCHES = ("beq", "bne", "blt", "bge", "bltu", "bgeu")


def _prediction_source() -> str:
    """Repeat each signed displacement and condition at the same PC with opposite outcomes."""
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t2, 0"]
    for name in _BRANCHES:
        first = int(name in ("bne", "blt", "bltu"))
        lines.extend((
            "li t0, 0", "li t1, 2", f"again_{name}:",
            f"{name} zero, t0, skip_{name}", "addi t2, t2, 1",
            f"skip_{name}:", "addi t0, t0, 1", "addi t1, t1, -1",
            f"bne t1, zero, again_{name}",
            f"li t0, {first}", f"j test_{name}",
            f"back_{name}:", f"li t0, {1 - first}",
            f"test_{name}:", f"{name} zero, t0, back_{name}",
        ))
    lines.extend((
        "call direct", "la c14, indirect", "cjr c14", "nop",
        "direct:", "addi t2, t2, 1", "ret", "nop",
        "indirect:", "li t0, 1", f"li t1, {len(_BRANCHES) + 1}",
        "beq t2, t1, exit", "li t0, 3",
        "exit:", "li t1, tohost", "csetaddr c31, c8, t1", "sd t0, 0(c31)",
        "halt:", "j halt", ".data", ".align 3", "tohost:", ".dword 0",
    ))
    return "\n".join(lines) + "\n"


def _target(pc: int, word: int) -> int:
    """Recover a direct target using the model-derived displacement pieces."""
    slot, = (s for s in dialect.TABLE["beq" if word & 0x7F == 0x63 else "cjal"].slots
             if s.kind == "sym")
    bits = sum(((word >> lo) & ((1 << (hi - lo + 1)) - 1)) << start
               for hi, lo, _, start in slot.pieces)
    return pc + (bits - (1 << slot.width) if bits >> (slot.width - 1) else bits)


def _prediction_events(program: Program) -> list[str]:
    """Check static direction and address at scan, then the resolved redirect at execute."""
    expected = []
    outcomes: dict[tuple[int, int], set[bool]] = {}
    jumps: set[str] = set()
    insns = [row.split() for row in program.golden if row.startswith("I ")]
    for (_, address, bits), (_, successor, _) in pairwise(insns):
        pc, word, actual = int(address, 16), int(bits, 16), int(successor, 16)
        opcode = word & 0x7F
        if opcode not in (0x63, 0x67, 0x6F):
            continue
        taken = opcode != 0x63 or actual != pc + 4
        valid = opcode == 0x6F or (opcode == 0x63 and bool(word >> 31))
        target = _target(pc, word) if valid else 0
        if opcode == 0x63:
            if taken and actual != _target(pc, word):
                raise ValueError("Sail branch escaped its encoded displacement")
            outcomes.setdefault((pc, word), set()).add(taken)
        elif opcode == 0x6F:
            if actual != target:
                raise ValueError("Sail jump escaped its encoded displacement")
            jumps.add("direct")
        else:
            jumps.add("return" if word >> 15 & 31 == 1 else "indirect")
        redirect = opcode == 0x67 or actual != (target if valid else pc + 4)
        expected.extend((f"P {address} {bits} {int(valid)} {target:016X}",
                         f"A {address} {successor} {int(taken)} {int(redirect)}"))
    covered = {(word >> 12 & 7, word >> 31) for (_, word), seen in outcomes.items() if len(seen) == 2}
    if (covered != {(dialect.TABLE[name].word >> 12 & 7, sign) for name in _BRANCHES for sign in (0, 1)}
            or jumps != {"direct", "return", "indirect"}):
        raise ValueError("incomplete repeated-site branch or jump coverage")
    return expected


def _scan_predictions(binary: Path, output: Path) -> dict[str, object]:
    """Exercise the real frontend separately from the ordinary-fetch program."""
    expected = sum((1 << slot.width) // slot.align
                   for name in (*_BRANCHES, "cjal")
                   for slot in dialect.TABLE[name].slots if slot.kind == "sym")
    expected += 32 * 32  # Every source and destination pair on a zero-offset register jump.
    case = output / "scan"
    case.mkdir()
    clean = subprocess.run([str(binary), "+scan"], cwd=case, capture_output=True,
                           text=True, check=False, timeout=60)
    log = clean.stdout + clean.stderr
    (case / "check.log").write_text(log, encoding="utf-8")
    if clean.returncode or [line for line in log.splitlines() if not line.startswith("- ")] != [
            f"SCANNED {expected}"]:
        raise ValueError(f"frontend scan failed: {log}")
    control = subprocess.run([str(binary), "+scan", "+history"], cwd=case,
                             capture_output=True, text=True, check=False, timeout=60)
    log = control.stdout + control.stderr
    (case / "history.log").write_text(log, encoding="utf-8")
    finding = "static prediction mismatch 00000063 expected 0 0000000000000000 actual 1 0000000100000000"
    if not control.returncode or log.count(finding) != 1:
        raise ValueError(f"frontend history control failed: {log}")
    return {"checked": expected, "history_control": finding}


def _check_fetches(program: Program, fetched: list[str]) -> None:
    """A misprediction first fetches the encoded prediction before the redirect."""
    segments = image.read_fixed_loads(program.elf, allow_empty_loads=program.name == "boot-fixture").segments
    code = image.ExecutableImage(tuple(sorted(
        (segment.address, segment.data) for segment in segments
        if segment.flags & image.PF_X)))
    expected: list[str] = []
    prediction = None
    indirect = False
    wrote_status = False
    after_drain = False
    expired_on_write = False
    for group in trace.instruction_groups(program.golden):
        record = group[0]
        _, address, bits = record.split()
        pc, word = int(address, 16), int(bits, 16)
        # An indirect transfer always redirects, even to the sequential
        # address. The same word can have different executing authority.
        if prediction is not None and (indirect or pc != prediction):
            predicted = code.word(prediction)
            # A final indirect transfer can discard the first untouched
            # word of [reset SRAM](../../rtl/vos_sram_path.sv).
            final_jump = {"cap-control": 1, "gallina-hello": 1, "boot-fixture": 5}.get(program.name)
            if (predicted is None and final_jump is not None
                    and code.word(prediction - 4) == dialect.encode("cjalr", [0, final_jump, 0], prediction - 4)
                    and any(base + len(data) == prediction for base, data in code.regions)
                    and not any(s.address < prediction + 4 and s.address + len(s.data) > prediction
                                for s in segments)):
                predicted = 0
            if predicted is None:
                raise ValueError("predicted fetch out of bounds")
            expected.append(f"I {prediction:016X} {predicted:08X}")
        if group[-1] == "T 1 7":
            # The packet at the preempted PC carries a zero word. The
            # discarded fetch still supplied the actual instruction.
            fetched_word = code.word(pc)
            if word or fetched_word is None:
                raise ValueError("invalid interrupt boundary")
            record = f"I {pc:016X} {fetched_word:08X}"
        if wrote_status or word == 0x30200073:
            # A write to mstatus discards the first following fetch.
            # The front end also refetches each mret before returning.
            expected.append(record)
        # A draining fence flushes fetch. Depending on whether an older
        # write occupied the bus, the first successor may already have
        # been fetched. Only one identical discarded successor is legal.
        if after_drain and fetched[len(expected):len(expected) + 2] == [record, record]:
            expected.append(record)
        after_drain = _drains(word) and not group[-1].startswith("T ")
        expected.append(record)
        prediction = None
        indirect = word & 0x7F == 0x67
        # On immediate expiry the interrupted word was already queued
        # behind the comparator store. A WFI instead halts fetch, so
        # both the interrupted word and its fall-through arrive on wake.
        # Behind a direct comparator store a stalled load holds the
        # shared read channel until expiry. No fall-through arrives.
        stalled_read = program.name == "timer-faults" and group[-1] == "T 0 5"
        if group[-1].startswith("T ") and not stalled_read and not (expired_on_write and group[-1] == "T 1 7"):
            prediction = pc + 4
        elif word & 0x7F in (0x63, 0x67):
            prediction = _target(pc, word) if word & 0x8000007F == 0x80000063 else pc + 4
        # Trap entry also updates mstatus. Only a successful CSR write
        # ends with the status effect and discards the following fetch.
        wrote_status = word & 0xFFF0007F == 0x30000073 and group[-1].startswith("C 300 ")
        expired_on_write = ("C 344 0000000000000080" in group and
                            any(row.startswith("W ") and program.device_paths.get(int(row.split()[1], 16)) == 6
                                for row in group))
    # The final self-loop can be fetched while the already committed exit store drains.
    halt = f"I {program.halt:016X} 0000006F"
    if (code.word(program.halt) != 0x6F or fetched[:len(expected)] != expected
            or any(line != halt for line in fetched[len(expected):])):
        first = next((i for i, (want, got) in enumerate(zip_longest(expected, fetched)) if want != got), 0)
        raise ValueError(f"fetched words differ from the canonical success path at {first}: "
                         f"expected {expected[first:first+3]}, observed {fetched[first:first+3]}")


_GRANT_PERIOD = 64
_LOAD_PATHS: dict[str, capability_observer.LoadPath] = {
    "0": "bank", "1": "forwarded", "2": "bitmap", "3": "uart", "4": "block", "5": "dtb",
}


def _scheduled_paths(program: Program, phase: int, events: list[str]) -> dict[int, bool]:
    """Predict unmerged codeword issues on the bounded revocation path.

    Every consecutive pair of stores to one SRAM row on this path is
    separated by a load or a device drain. An issued head still forwards
    on its departure edge. A new store first becomes eligible one edge later.
    """
    accesses = deque((order, row.split()) for order, group in enumerate(trace.instruction_groups(program.golden))
                     for row in group if row.startswith(("W ", "R ")))
    pending: deque[tuple[int, int, int, int]] = deque()
    paths: dict[int, bool] = {}
    prior = -1
    due = None
    for event in events:
        _, tick, kind, location, *data = event.split()
        cycle, addr = int(tick), int(location, 16)
        if cycle < prior or cycle < 0 or (due is not None and cycle > due):
            raise ValueError(f"out-of-order observation or missed SRAM grant at {cycle}")
        prior = cycle
        if kind == "I":
            if (not pending or cycle != due
                    or (addr, *(int(value, 16) for value in data)) != pending.popleft()):
                raise ValueError(f"unexpected SRAM issue at {cycle}")
            due = cycle + _GRANT_PERIOD if pending else None
            continue
        if not accesses or data:
            raise ValueError(f"unexpected access at {cycle}")
        order, (op, address, width, tag, value) = accesses.popleft()
        if addr != int(address, 16) or kind != ("M" if addr == program.bitmap else op):
            raise ValueError(f"scheduled access diverged at {order}")
        if kind == "M":
            if pending:
                raise ValueError(f"undrained device access at {order}")
        elif kind == "W":
            if not pending:
                due = cycle + ((phase - cycle) % _GRANT_PERIOD or _GRANT_PERIOD)
            lane = addr % 32
            pending.append((addr - lane, ((1 << int(width)) - 1) << lane,
                            int(tag) << (lane // 8), int(value, 16) << (8 * lane)))
        else:
            paths[order] = any(row == addr & ~31 and mask & (0xff << (addr & 24))
                               for row, mask, _, _ in pending)
    if pending or accesses:
        raise ValueError("incomplete scheduled SRAM observations")
    return paths


def _drains(word: int) -> bool:
    """Only a zero mode ordinary fence can request a store-to-load barrier."""
    return word == 0x400F or (
        word & 0xF000707F == 0x0F and bool(word & 0x05000000) and bool(word & 0x00A00000))


def _expected_transfers(program: Program, forwarded: bool, paths: dict[int, bool] | None = None) -> list[str]:
    """Device grants drain all earlier stores. Only subsequent writes can forward."""
    expected = []
    pending: set[int] = set()
    faults = iter(program.faults)
    for order, group in enumerate(trace.instruction_groups(program.golden)):
        _, pc, bits = group[0].split()
        if _drains(int(bits, 16)) and not group[-1].startswith("T "):
            pending.clear()
            if program.name in ("memory-model", "fence-stores"):
                expected.append(f"G {order} {pc} {bits}")
        if group[-1] in ("T 0 5", "T 0 7"):
            fault = next(faults, None)
            if (fault is None or group[-1] != f"T 0 {fault.cause}" or
                    f"C 343 {fault.address:016X}" not in group or
                    any(row.startswith(("R ", "W ", "X ")) for row in group)):
                raise ValueError(f"unexpected access fault at {pc}")
            kind = "R" if fault.cause == 5 else "W"
            if kind == "W":
                expected.append(f"W {fault.address:016X} {fault.width} 0 0000000000000000")
            expected.append(f"E {kind} {fault.address:016X} {fault.width} {fault.response}")
        for record in group[1:]:
            if not record.startswith(("W ", "R ")):
                continue
            kind, address, width, tag, bits = record.split()
            value = bits.zfill(16)
            addr = int(address, 16)
            granule = addr // 8
            device = 2 if addr == program.bitmap else program.device_paths.get(addr)
            if kind == "W":
                expected.append(f"W {address} {width} {tag} {value}")
                pending.add(granule)
            if device is not None:
                expected.append(f"M {kind} {address} {value}")
                pending.clear()
                if kind == "W":
                    expected.append(f"D {order} {pc} {address}")
            if kind == "W":
                expected.append(f"B {address}")
            else:
                path = device if device is not None else int(
                    paths[order] if paths is not None else forwarded and granule in pending)
                expected.append(f"L {order} {pc} {path} {address} {tag}{value}")
    if next(faults, None) is not None:
        raise ValueError("missing access fault")
    return [*expected, f"EXIT {program.tohost:016X}"]


def _observations(program: Program, log: str, forwarded: bool, phase: int | None = None
                  ) -> list[capability_observer.Sample]:
    """Check independent fetch, store, response and HTIF events through the final bus reply."""
    transfers: list[str] = []
    predictions: list[str] = []
    schedule: list[str] = []
    backend: list[str] = []
    fetched: list[str] = []
    replay = None
    samples: list[capability_observer.Sample] = []
    for line in log.upper().splitlines():
        if line.startswith("F "):
            word = "I " + line[2:]
            if replay is not None:
                if word != replay:
                    raise ValueError("frontend retry changed address or data")
                replay = None
            else:
                fetched.append(word)
        elif line.startswith("REPLAY "):
            if replay is not None or not fetched or line.split()[1] != fetched[-1].split()[1]:
                raise ValueError("unexpected frontend replay")
            replay = fetched[-1]
        elif line.startswith(("W ", "M ", "D ", "B ", "E ", "EXIT ")):
            transfers.append(line)
        elif line.startswith("G "):
            # Keep the drain in bus order even though its cycle count is checked separately.
            transfers.append(line.rsplit(" ", 1)[0])
        elif line.startswith(("P ", "A ")):
            predictions.append(line)
        elif phase is not None and line.startswith("S "):
            schedule.append(line)
        elif line.startswith(("TX ", "K ")):
            backend.append(line)
        elif line.startswith("L "):
            _, order, pc, path, addr, raw, rd, delivered = line.split()
            transfers.append(line.rsplit(" ", 2)[0])
            samples.append(capability_observer.Sample(
                int(order), int(pc, 16), _LOAD_PATHS[path],
                int(addr, 16), int(raw, 16), int(rd), int(delivered, 16)))
        elif line and not line.startswith("- "):
            raise ValueError(f"unexpected simulation output: {line}")
    paths = None if phase is None else _scheduled_paths(program, phase, schedule)
    if tuple(backend) != program.backend:
        raise ValueError(f"physical device effects diverged: {backend}")
    expected = _expected_transfers(program, forwarded, paths)
    controls = _prediction_events(program) if program.name == "prediction" else []
    for index, (want, got) in enumerate(zip_longest(controls, predictions)):
        if want != got:
            raise ValueError(f"prediction event {index}: expected {want!r}, observed {got!r}")
    if replay is not None:
        raise ValueError("unfinished frontend replay")
    for index, (want, got) in enumerate(zip_longest(expected, transfers)):
        if want != got:
            raise ValueError(f"bus event {index}: expected {want!r}, observed {got!r}")
    _check_fetches(program, fetched)
    return samples


@dataclass(frozen=True)
class Capture:
    wire: bytes
    samples: list[capability_observer.Sample]
    timing: tuple[str, ...] = ()
    terminal: bytes = b""


def _capture(program: Program, log: str, wire: bytes, forwarded: bool, phase: int | None = None) -> Capture:
    timing: tuple[str, ...] = ()
    terminal = bytearray()
    if program.name in ("gallina-hello", "boot-fixture"):
        lines = log.upper().splitlines()
        for index, line in enumerate(lines):
            if line.startswith("H "):
                if (len(line) != 4 or not line[2:].isalnum() or index < 2
                        or lines[index - 1] != f"B {program.tohost:016X}"
                        or not lines[index - 2].startswith(f"W {program.tohost:016X} 8 0 01010000000000")):
                    raise ValueError("unpaired terminal observation")
                terminal.extend(bytes.fromhex(line[2:]))
        log = "\n".join(line for line in lines if not line.startswith("H "))
    if program.name in ("wakeup", "responses", "timer-faults"):
        timing = tuple(line for line in log.splitlines() if line.startswith("Q "))
        log = "\n".join(line for line in log.splitlines() if not line.startswith("Q "))
    elif program.name in ("memory-model", "fence-stores"):
        timing = tuple(line.upper() for line in log.splitlines() if line.startswith("G "))
    return Capture(wire, _observations(program, log, forwarded, phase), timing, bytes(terminal))


def _check_control(program: Program, baseline: Capture, changed: Capture, fault: str, order: int) -> str:
    """Require the selected tag alone to change, with the probe mirroring an actual bad write."""
    correct = rtltrace.decode_v2(baseline.wire)
    wrong = rtltrace.decode_v2(changed.wire)
    groups = list(trace.instruction_groups(correct.records))
    x = groups[order][-1].split()
    if x[:3] != ["X", "13", "0"]:
        raise ValueError("expected a restricted load")
    x[2] = "1"
    groups[order][-1] = " ".join(x)
    if wrong.records != [record for group in groups for record in group]:
        raise ValueError("control did not change exactly one write probe tag")
    expected = [replace(sample, delivered=sample.delivered | (1 << 64))
                if fault == "delivery" and sample.order == order else sample
                for sample in baseline.samples]
    if changed.samples != expected:
        raise ValueError("wrong register or memory response changed")
    try:
        capability_observer.compare(program.golden, changed.wire, changed.samples)
    except capability_observer.LoadMismatchError as error:
        kind = {"probe": "write probe", "delivery": "register delivery"}[fault]
        if (error.order, error.kind) == (order, kind):
            return kind
        raise
    raise ValueError(f"undetected {fault} fault at retirement {order}")


def _simulate(binary: Path, case: Path, program: Program, forwarded: bool,
              *args: str, phase: int | None = None) -> Capture:
    case.mkdir()
    _install(program, case)
    argv = [str(binary), *args]
    if forwarded:
        argv.append("+forward")
    if phase is not None:
        argv.append(f"+phase={phase}")
    if program.devices:
        argv.append("+devices")
    done = subprocess.run(argv, cwd=case, capture_output=True, text=True, check=False, timeout=30)
    log = done.stdout + done.stderr
    (case / "check.log").write_text(log, encoding="utf-8")
    if done.returncode:
        raise ValueError(f"{case.name} simulation failed:\n{log}")
    return _capture(program, log, (case / "rtl.frame").read_bytes(), forwarded, phase)


def _sail(lane: env.Environment, output: Path, name: str, assembler: asm.Assembler, *,
          record_sites: bool = False) -> Program:
    from vos.cli import model

    sections, symbols, entry = assembler.assemble(record_sites=record_sites)
    elf = output / f"{name}.elf"
    image.write_elf(elf, sections, symbols, entry)
    executable = elf.read_bytes()
    status, detail, records = model._run_member(lane, lane.profile, elf, 30)
    if status != "PASS" or records is None or executable != elf.read_bytes():
        raise ValueError(f"{name}: Sail execution failed {detail}")
    halt = "__vos_halt" if name == "gallina-hello" else "halt"
    return Program(name, executable, symbols["tohost"][1], symbols[halt][1], records)


def _member(lane: env.Environment, output: Path, name: str) -> Program:
    corpus = differential.load(lane.root)
    member, = (row for row in corpus.members if row.name == name)
    source = corpus.source(member).read_text(encoding="utf-8")
    program = _sail(lane, output, name, asm.Assembler(source, member.source))
    if (member.records != len(program.golden) or trace.digest(program.golden) != member.digest
            or member.checks != differential.count_checks(source)):
        raise ValueError(f"{name}: Sail manifest disagreement")
    return program


def _client_output(program: Program, terminal: bytes) -> None:
    """Bind the Sail terminal log to every HTIF store, including the final exit."""
    prefix = f"W {program.tohost:016X} "
    writes = [row for row in program.golden if row.startswith(prefix)]
    expected = [f"{prefix}8 0 01010000000000{value:02X}" for value in terminal]
    expected.append(f"{prefix}8 0 0000000000000001")
    if not terminal or writes != expected or program.golden[-1] != expected[-1]:
        raise ValueError("terminal bytes disagree with HTIF writes")


def _client_controls(binary: Path, output: Path, program: Program, baseline: Capture) -> dict[str, str]:
    """Require each observation control to keep the exact successful execution."""
    controls = {}
    for mode, expected in (("omit_byte", baseline.terminal[1:]),
                           ("change_byte", bytes([baseline.terminal[0] ^ 1]) + baseline.terminal[1:])):
        changed = _simulate(binary, output / mode, program, False, "+client", f"+{mode}")
        if changed != replace(baseline, terminal=expected):
            raise ValueError(f"{mode}: changed more or less than the selected terminal observation")
        try:
            _client_output(program, changed.terminal)
        except ValueError:
            controls[mode] = changed.terminal.hex()
        else:
            raise ValueError(f"{mode}: accepted an incorrect terminal observation")
    return controls


def _boot_fixture(lane: env.Environment, binary: Path, output: Path) -> tuple[Program, Capture, dict[str, object]]:
    """Check the composed fixture through reset release, trap, return and exit."""
    recipe = boot.load_recipe(lane.root, "tools/boot/fixture-recipe.json")
    reference = output / "sail-boot"
    record = boot.compose(lane.root, recipe, reference)
    elf = (reference / "image.elf").read_bytes()
    configuration = (lane.root / recipe.configuration).read_bytes()
    loads = image.read_fixed_loads(elf, allow_empty_loads=True)
    sail, findings = boot.observe_staged_image(
        lane.simulator, reference, configuration, elf, boot.entries_of(record), recipe.tohost,
        inst_limit=recipe.inst_limit, timeout=30, executable=rtl_boot._executable(loads),
        keep_trace=True, strict_trace=True, staging_label="boot fixture", temporary_prefix="rtl-boot-")
    findings.extend(boot.run_findings(sail, record))
    findings.extend(boot.against_expected(sail, receipts.digest_bytes(elf), recipe.expected))
    if findings:
        raise ValueError(f"Sail boot fixture: {findings}")
    golden = trace.normalize_commit((reference / "trace.log").read_text(encoding="utf-8").splitlines())
    exit_pc, = [int(group[0].split()[1], 16) for group in trace.instruction_groups(golden)
                if group[-1] == f"W {recipe.tohost:016X} 8 0 0000000000000001"]
    program = Program("boot-fixture", elf, recipe.tohost, exit_pc + 4, golden)
    _client_output(program, sail.console)
    port = rtl_boot_port.ScalarPort(binary, output, recipe.tohost)
    config_hash = receipts.digest(lane.profile)
    refusals = {}
    for mode, reason in (("omit_word", "physical readback differs"),
                         ("change_word", "physical readback differs"),
                         ("tag_word", "ordinary image load left capability tags"),
                         ("reset_after", "reset epoch expired")):
        port.control = mode
        try:
            rtl_boot.load(port, recipe, elf, configuration, config_hash)
        except rtl_boot.LoaderError as error:
            if not str(error).startswith(reason) or port.held != list(range(1, port.epoch + 1)):
                raise
            refusals[mode] = str(error)
        else:
            raise ValueError(f"boot loader accepted {mode}")
    port.control = ""
    loaded = rtl_boot.load(port, recipe, elf, configuration, config_hash)
    log = (port.case / "check.log").read_text(encoding="utf-8")
    capture = _capture(program, log, (port.case / "rtl.frame").read_bytes(), False)
    _check_traps(program, capture)
    projected = rtl_boot.compare(loaded, attempt=port.epoch, frame=capture.wire,
                                 console=capture.terminal, complete=True)
    if (projected.events != sail.projection.events or projected.trace_digest != sail.projection.trace_digest
            or capture.terminal != sail.console or boot.stale(lane.root, record, reference)):
        raise ValueError("boot comparison or staged input mismatch")
    return program, capture, {
        "snapshots": port.snapshots, "refusals": refusals, "held": port.held,
        "released": loaded.attempt, "loaded_bytes": sum(len(s.data) for s in loads.segments),
        "console_hex": capture.terminal.hex(), "events": projected.events,
        "expected": boot.expected_block(sail, receipts.digest_bytes(elf)),
    }


def _device_program(lane: env.Environment, output: Path, first: int, limit: int) -> Program:
    """Run one image with the same generated DTB, polled UART and initial block medium."""
    uart = config.integer(lane.profile, "platform", "uart", "base")
    block = block_authority.fixture(lane.root)
    tree = io_compare.device_tree(lane.root, lane.simulator, output)
    if (uart is None or first % 8 or limit % 8 or not tree.startswith(bytes.fromhex("d00dfeed"))
            or not len(tree) <= limit - first <= 65536):
        raise ValueError("missing UART or invalid DTB")
    rom = tree.ljust(limit - first, b"\0")
    words = range(0, len(rom), 8)
    routes = {first + offset: 5 for offset in words}
    routes.update({uart + 20: 3, uart + 28: 3})
    routes.update({block.base + offset: 4 for offset in range(0, 256 + block.block_bytes, 8)})
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1",
             f"li t0, {first}", "csetaddr c9, c8, t0", f"li t3, {len(words)}", "scan:",
             "ld t0, 0(c9)", "lc c10, 0(c9)", "cincoffsetimm c9, c9, 8", "addi t3, t3, -1", "bnez t3, scan"]
    lines.extend((f"li t0, {uart}", "csetaddr c9, c8, t0", "lw t1, 20(c9)", "li t0, 0x141",
                  "sw t0, 28(c9)", "nop", "nop", "lw t1, 20(c9)", f"li t0, {block.base}",
                  "csetaddr c9, c8, t0", "ld t1, 0(c9)", "ld t1, 8(c9)", "ld t1, 16(c9)"))
    width = block.block_bytes
    original = block.backing[width:2 * width]
    replacement = bytes((i * 13 + 5) % 256 for i in range(width))
    backend = ["TX 41"]
    for command, number, payload in ((1, 1, original), (2, 0, replacement),
                                     (3, 0, bytes(width)), (1, 0, replacement)):
        lines.extend((f"li t0, {number}", "sd t0, 40(c9)"))
        if command == 2:
            for i in range(0, width, 8):
                lines.extend((f"li t0, {int.from_bytes(payload[i:i + 8], 'little')}", f"sd t0, {256 + i}(c9)"))
        lines.extend((f"li t0, {command}", "sd t0, 48(c9)", *(["nop"] * block.poll_limit),
                      "ld t1, 24(c9)", "ld t2, 32(c9)"))
        if command == 1:
            lines.extend(f"ld t1, {256 + i}(c9)" for i in range(0, width, 8))
        lines.extend(("li t0, 1", "sd t0, 56(c9)"))
        backend.append(f"K {command} {number} {payload[::-1].hex().upper()}")
    lines.extend(("li t0, 1", "li t1, tohost", "csetaddr c31, c8, t1", "sd t0, 0(c31)",
                  "halt:", "j halt", ".data", ".align 3", "tohost:", ".dword 0"))
    source = "\n".join(lines) + "\n"
    (output / "devices.s").write_text(source, encoding="ascii")
    assembler = asm.Assembler(source, "devices.s")
    sections, symbols, entry = assembler.assemble()
    elf = image.elf_bytes(sections, symbols, entry)
    executable = output / "devices.elf"
    executable.write_bytes(elf)
    blob = output / "tree.dtb"
    blob.write_bytes(tree)
    terminal = output / "devices.terminal"
    done = subprocess.run([str(lane.simulator), "--config", str(lane.profile), "--trace-commit",
                           "--terminal-log", str(terminal), "--device-tree-blob", str(blob), "--inst-limit",
                           "100000", str(executable)], cwd=output, capture_output=True, text=True,
                          check=False, timeout=30)
    log = done.stdout + done.stderr
    if (done.returncode or "SUCCESS" not in log or terminal.read_bytes() != b"A" or
            executable.read_bytes() != elf or blob.read_bytes() != tree):
        raise ValueError(f"Sail device workload failed: {log[-800:]}")
    golden = trace.normalize_commit(log.splitlines())
    reads = [row for row in golden if row.startswith("R ")]
    expected = [f"R {first + i:016X} 8 0 {rom[i:i + 8][::-1].hex().upper()}" for i in words for _ in range(2)]
    expected.extend([f"R {uart + 20:016X} 4 0 0000003C"] * 2)
    for offset, value in ((0, 1), (8, width), (16, block.block_count)):
        expected.append(f"R {block.base + offset:016X} 8 0 {value:016X}")
    for data in (original, b"", b"", replacement):
        expected.extend((f"R {block.base + 24:016X} 8 0 0000000000000002",
                         f"R {block.base + 32:016X} 8 0 0000000000000000"))
        expected.extend(f"R {block.base + 256 + i:016X} 8 0 {data[i:i + 8][::-1].hex().upper()}"
                        for i in range(0, len(data), 8))
    for index, (want, got) in enumerate(zip_longest(expected, reads)):
        if want != got:
            raise ValueError(f"device read {index}: expected {want}, Sail returned {got}")
    return Program("devices", elf, symbols["tohost"][1], symbols["halt"][1], golden,
                   device_paths=routes, devices=rom + block.backing, backend=tuple(backend))


def _trap_source(source: str) -> str:
    """Install the handler via the integer view of the reset code grant."""
    markers = list(differential.CHECK_RE.finditer(source))
    setup = "la      c9, handler\n        cspecialrw cnull, mtcc, c9"
    if ([int(mark[1]) for mark in markers] != [*range(1, 10), 0] or source.count(setup) != 1
            or source.count("handler:\n") != 1 or source.count("        bnez    t5, fail") != 9):
        raise ValueError("unexpected cap-trap source")
    return (source.replace(setup, "li      t4, handler\n        csrw    mtvec, t4")
            .replace("handler:\n", "handler:\n        csrr    t4, mstatus\n")
            .replace("        bnez    t5, fail", "        csrr    t4, mstatus\n        bnez    t5, fail"))


def _authority_source(source: str) -> str:
    """Enter a bounded handler from a caller without system-register authority."""
    lines = [
        ".text", ".globl _start", "_start:", "cmove c8, c1",
        # Check reset, swaps, the zero source and an explicitly untagged write.
        "cspecialrw c10, mtdc, c8", "cspecialrw c11, mtdc, cnull",
        "cspecialrw c11, mtdc, c10", "cspecialrw c10, mtdc, cnull",
        "cspecialrw cnull, mtdc, c8",
        # MEPCC stores the raw capability. Only the read view aligns its cursor.
        "la c12, restricted", "csealentry c13, c12",
        "cspecialrw c14, mepcc, c13", "cspecialrw c14, mepcc, cnull",
        "cincoffsetimm c13, c12, 1", "cspecialrw c14, mepcc, c13",
        "cspecialrw c14, mepcc, cnull", "csealentry c13, c13",
        "cspecialrw c14, mepcc, c13", "cspecialrw c14, mepcc, cnull",
        # MTCC aligns when written. Return to the restricted caller on every trap.
        "la c9, handler", "csetboundsimm c9, c9, 128", "cincoffsetimm c9, c9, 1",
        "cspecialrw c14, mtcc, c9", "cspecialrw c14, mtcc, cnull",
        "li t0, 0x1cb", "candperm c12, c12, t0", "cjr c12", "restricted:",
        "cspecialrw c15, pcc, cnull",
    ]
    for index, name in enumerate(("mtcc", "mtdc", "mepcc"), 1):
        # The reported index names the special register, including its bank bit.
        tval = ((32 + dialect.SCRS[name]) << 5) | 24
        for operand in ("cnull", "c8"):
            lines.extend((f"li gp, {index}", "li t5, 28", f"li t6, {tval}",
                          f"cspecialrw c16, {name}, {operand}", "bnez t5, fail"))
    marker = "        li      gp, 0\n"
    if source.count(marker) != 1:
        raise ValueError("unexpected trap handler boundary")
    tail = source[source.index(marker):].replace("handler:\n", """handler:
        cspecialrw c17, pcc, cnull
        cspecialrw c18, mepcc, cnull
        cspecialrw c19, mtdc, cnull
""")
    return "\n".join(lines) + "\n" + tail


def _access_faults(uart: int, size: int) -> tuple[AccessFault, ...]:
    hole = uart + size
    return (
        AccessFault("lw t1", uart + 28, 4, 5, 2),  # write-only UART data
        AccessFault("sw zero", uart + 20, 4, 7, 2),  # read-only UART status
        AccessFault("ld t1", hole, 8, 5, 3),
        AccessFault("sd zero", hole, 8, 7, 3),
        AccessFault("lc c6", hole + 8, 8, 5, 3),
    )


def _access_fault_source(source: str, uart: int, size: int) -> tuple[str, tuple[AccessFault, ...]]:
    """Exercise slave and decode errors through the checked trap handler."""
    cases = _access_faults(uart, size)
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t4, handler",
             "csrw mtvec, t4", "li t1, 73", "li t2, 73"]
    for index, fault in enumerate(cases, 1):
        lines.extend((f"li gp, {index}", f"li t5, {fault.cause}", f"li t6, {fault.address}",
                      "csetaddr c10, c8, t6", f"{fault.instruction}, 0(c10)",
                      "bnez t5, fail", "bne t1, t2, fail"))
    marker = "        li      gp, 0\n"
    if source.count(marker) != 1:
        raise ValueError("unexpected trap handler boundary")
    return "\n".join(lines) + "\n" + source[source.index(marker):], cases


def _timer_fault_source(clint: int, uart: int, size: int) -> tuple[str, tuple[AccessFault, ...]]:
    """Take the fault first and observe the pending bit before the synchronous return."""
    cases = _access_faults(uart, size)
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t0, handler", "csrw mtvec, t0",
             f"li t0, {clint + 0x4000}", "csetaddr c9, c8, t0",
             f"li t0, {clint + 0xbff8}", "csetaddr c10, c8, t0",
             "li t1, 73", "li t2, 73", "li s2, 5", "li s3, 0", "li s4, 0", "li s5, 128", "csrw mie, zero"]
    for status in (0, 8):
        lines.extend((f"li t0, {status}", "csrw mstatus, t0"))
        for fault in cases:
            lines.extend((f"li t5, {fault.cause}", f"li t6, {fault.address}", "csetaddr c11, c8, t6",
                          "sd zero, 0(c10)", "sd s2, 0(c9)", f"{fault.instruction}, 0(c11)",
                          "addi s4, s4, 1", "bne s3, s4, fail", "bne t1, t2, fail"))
    lines.extend(("li t0, 1", "j exit", "handler:", "csrr t0, mcause", "blt t0, zero, interrupt",
                  "bne t0, t5, fail", "csrr t0, mtval", "bne t0, t6, fail",
                  "csrr t0, mepc", "addi t0, t0, 4", "csrw mepc, t0",
                  "csrr t0, mip", "bne t0, s5, fail", "mret",
                  "interrupt:", "csrr t0, mip", "bnez t0, fail", "bne s3, s4, fail",
                  "addi s3, s3, 1", "mret", "fail:", "li t0, 3", "exit:", "li t1, tohost",
                  "csetaddr c31, c8, t1", "sd t0, 0(c31)", "halt:", "j halt",
                  ".data", ".align 3", "tohost:", ".dword 0"))
    return "\n".join(lines) + "\n", cases * 2


def _register_source() -> str:
    """Exercise source, selector and destination aliases followed by immediate consumers."""
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "la c9, halt", "csealentry c9, c9"]
    for move in ("cmovz", "cmovn"):
        for selector in ("zero", "c8", "c9", "t0"):
            for target in ("cnull", "c10", "c11", "ct0"):
                lines.extend(("cmove c10, c9", "cmove c11, c8", "li t0, 1",
                              f"{move} {target}, c10, {selector}", f"cmove c12, {target}"))
    lines.extend(("beq zero, zero, skip", "cclear 0, 0xffff", "skip:", "cmove c31, c8"))
    for half in (0, 1):
        root = "c31" if half == 0 else "c8"
        for bit in range(16):
            reg = f"c{16 * half + bit}"
            lines.extend((f"cmove {reg}, {root}", f"cclear {half}, {1 << bit}", f"cmove c10, {reg}"))
        for mask in (0, 0x5555, 0xaaaa, 0xffff):
            lines.extend(f"cmove c{i}, {root}" for i in range(16 * half, 16 * half + 16))
            lines.append(f"cclear {half}, {mask}")
        if half == 0:
            lines.append("cmove c8, c31")
    lines.extend(("li t0, 1", "li t1, tohost", "csetaddr c31, c8, t1", "sd t0, 0(c31)",
                  "halt:", "j halt", ".data", ".align 3", "tohost:", ".dword 0"))
    return "\n".join(lines) + "\n"


_CSR_OPS = ("csrrw", "csrrs", "csrrc", "csrrwi", "csrrsi", "csrrci")
_IDENTIFIERS = ("mvendorid", "marchid", "mimpid", "mhartid", "mconfigptr")


def _csr_source() -> str:
    """Exercise every Zicsr form with and without source and destination effects."""
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t0, 0x80000689"]
    # The [machine scratch CSR](../../model/model/core/sys_regs.sail) has no assembler alias.
    bank = [dialect.CSRS[key] for key in ("mstatus", "misa", "mie", "mtvec", "mepc", "mcause", "mtval", "mip")]
    for address in (*bank, 0x340):
        for op in _CSR_OPS:
            nonzero = 31 if op.endswith("i") else 5
            for rd, operand in ((6, nonzero), (7, 0), (0, nonzero), (0, 0)):
                word = dialect.encode(op, [rd, address, operand], 0)
                lines.append(f".word 0x{word:08x}")
    for state in range(4):
        # Set every other bit, including the read-only summary bit.
        lines.extend((f"li t0, {-1 ^ ((3 - state) << 9)}", "csrrw t1, mstatus, t0", "csrr t2, mstatus"))
    lines.extend(("li t0, 1", "li t1, tohost", "csetaddr c31, c8, t1", "sd t0, 0(c31)",
                  "halt:", "j halt", ".data", ".align 3", "tohost:", ".dword 0"))
    return "\n".join(lines) + "\n"


def _identifier_source() -> str:
    """Contrast writes with pure reads, including a register containing zero."""
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t0, handler", "csrw mtvec, t0", "li t0, 0"]
    for csr in _IDENTIFIERS:
        for op in _CSR_OPS:
            lines.append(f"{op} t1, {csr}, {'1' if op.endswith('i') else 't0'}")
            if op not in ("csrrw", "csrrwi"):
                lines.append(f"{op} t2, {csr}, {'0' if op.endswith('i') else 'zero'}")
    # The [architectural checks](../../model/model/extensions/Zicsr/zicsr_insts.sail)
    # reject writes to read-only addresses before checking PCC authority.
    lines.extend(("la c12, restricted", "li t5, 0x1cb", "candperm c12, c12, t5", "cjr c12", "restricted:"))
    for csr in _IDENTIFIERS:
        lines.extend((f"csrr t2, {csr}", f"csrrw t1, {csr}, t0"))
    lines.extend(("csrr t2, mstatus", "csrrw t1, mstatus, t0"))
    lines.extend(("li t0, 1", "li t1, tohost", "csetaddr c31, c8, t1", "sd t0, 0(c31)",
                  "halt:", "j halt", "handler:", "csrr t4, mepc", "addi t4, t4, 4", "csrw mepc, t4", "mret",
                  ".data", ".align 3", "tohost:", ".dword 0"))
    return "\n".join(lines) + "\n"


def _counter_words() -> list[int]:
    """Read and write the counter banks, high halves, selectors and access controls."""
    addresses = [0x106, 0x306, 0x606, 0x320, *range(0x323, 0x340), *range(0x723, 0x740),
                 *(base + n for base in (0xb00, 0xb80, 0xc00, 0xc80) for n in range(32))]
    return [dialect.encode(op, [6, addr, src], 0) for addr in addresses for op, src in (("csrrs", 0), ("csrrw", 5))]


def _counter_source() -> str:
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t0, handler", "csrw mtvec, t0",
             "li t0, -1", "li t1, 123", "li s2, 0"]
    words = _counter_words()
    lines.extend(f".word 0x{word:08x}" for word in words)
    lines.extend((f"li t2, {len(words)}", "bne s2, t2, fail", "li t2, 123", "bne t1, t2, fail",
                  "li t0, 1", "j exit", "handler:", "csrr t4, mepc", "addi t4, t4, 4", "csrw mepc, t4",
                  "addi s2, s2, 1", "mret", "fail:", "li t0, 3", "exit:", "li t1, tohost",
                  "csetaddr c31, c8, t1", "sd t0, 0(c31)", "halt:", "j halt",
                  ".data", ".align 3", "tohost:", ".dword 0"))
    return "\n".join(lines) + "\n"


def _timer_source(compare: int) -> str:
    """Arm the comparator inside a synchronous handler with every enable setting."""
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t0, handler", "csrw mtvec, t0",
             f"li t0, {compare}", "csetaddr c9, c8, t0", "li s2, 128", "li s3, 0", "li s4, -1"]
    for status in (0, 8):
        for enable in (0, -1):
            lines.extend((f"li t0, {enable}", "csrw mie, t0", "csrr t1, mie", "bne t1, s2, fail",
                          "csrw mip, s4", "csrr t1, mip", "bnez t1, fail",
                          f"li t0, {status}", "csrw mstatus, t0", ".word 0x00100290",
                          "csrr t1, mip", "bnez t1, fail"))
    lines.extend(("li t0, 4", "bne s3, t0, fail", "li t0, 1", "j exit",
                  "handler:", "csrr t1, mcause", "blt t1, zero, interrupt", "li t2, 2", "bne t1, t2, fail",
                  "sd zero, 0(c9)", "sd s4, 0(c9)", "csrw mip, zero", "csrr t1, mip", "bne t1, s2, fail",
                  "csrr t1, mepc", "addi t1, t1, 4", "csrw mepc, t1", "mret",
                  "interrupt:", "csrr t1, mip", "bnez t1, fail", "addi s3, s3, 1", "mret",
                  "fail:", "li t0, 3", "exit:", "li t1, tohost", "csetaddr c31, c8, t1",
                  "sd t0, 0(c31)", "halt:", "j halt", ".data", ".align 3", "tohost:", ".dword 0"))
    return "\n".join(lines) + "\n"


def _timer_transfers(program: Program, capture: Capture, causes: list[int]) -> list[tuple[int, int]]:
    """Pair each synchronous handler with a deferred timer and two precise returns."""
    _check_memory(program, capture)
    groups = list(trace.instruction_groups(program.golden))
    headers = [row.split() for row in capture.wire.decode("ascii").splitlines() if row.startswith("P ")]
    traps = [i for i, group in enumerate(groups) if group[-1].startswith("T ")]
    if [groups[i][-1] for i in traps] != [row for cause in causes for row in (f"T 0 {cause}", "T 1 7")]:
        raise ValueError("wrong timer population")
    vector, = (row.split()[2] for row in program.golden if row.startswith("C 305 "))
    returns = [i for i, row in enumerate(headers) if row[4] == "30200073"]
    if len(returns) != len(traps):
        raise ValueError("missing timer return")
    transfers = list(zip(traps, returns, strict=True))
    for i, (trap, ret) in enumerate(transfers):
        pc = headers[trap][2]
        resume = f"{int(pc, 16) + (0 if i % 2 else 4):016X}"
        if (not trap < ret < len(headers) - 1 or headers[trap][3] != vector or headers[trap + 1][2] != vector
                or headers[ret][3] != resume or headers[ret + 1][2] != resume):
            raise ValueError("wrong timer vector or return address")
        if i % 2 and (trap != returns[i - 1] + 1 or headers[trap][4] != "00000000"
                      or groups[trap][1] != "C 344 0000000000000000"):
            raise ValueError("pending timer missed the return boundary")
    return transfers


def _check_timer(program: Program, capture: Capture) -> None:
    _timer_transfers(program, capture, [2] * 4)


def _wakeup_source(clint: int, *, responses: bool = False) -> str:
    """Expire on a comparator write, then on a wait or a counter write."""
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t0, handler", "csrw mtvec, t0",
             f"li t0, {clint + 0x4000}", "csetaddr c9, c8, t0",
             f"li t0, {clint + 0xbff8}", "csetaddr c10, c8, t0",
             "li s2, 6", "li s3, 0", "li s4, 0", "csrw mie, zero"]
    for status in (0, 8):
        for rearm in (False, True):
            lines.extend((f"li t0, {status}", "csrw mstatus, t0"))
            if rearm:
                lines.extend(("sd zero, 0(c10)", "sd s2, 0(c9)", "sd s2, 0(c10)" if responses else "wfi"))
            else:
                lines.append("sd zero, 0(c9)")
            # A late or repeated interrupt leaves the counters unequal.
            lines.extend(("addi s4, s4, 1", "bne s3, s4, fail"))
    lines.extend(("li t0, 1", "j exit", "handler:", "bne s3, s4, fail", "csrr t1, mcause", "bge t1, zero, fail",
                  "csrr t1, mip", "bnez t1, fail", "cspecialrw c14, mepcc, cnull",
                  "addi s3, s3, 1", "mret", "fail:", "li t0, 3", "exit:", "li t1, tohost",
                  "csetaddr c31, c8, t1", "sd t0, 0(c31)", "halt:", "j halt",
                  ".data", ".align 3", "tohost:", ".dword 0"))
    return "\n".join(lines) + "\n"


def _wakeup_traps(program: Program, capture: Capture, *, responses: bool) -> list[int]:
    """Require one timer trap per expiry and a precise return to the interrupted word."""
    _check_memory(program, capture)
    headers = [row.split() for row in capture.wire.decode("ascii").splitlines() if row.startswith("P ")]
    groups = list(trace.instruction_groups(program.golden))
    traps = [i for i, group in enumerate(groups) if group[-1].startswith("T ")]
    returns = [i for i, group in enumerate(groups) if group[0].endswith(" 30200073")]
    waits = [i for i, group in enumerate(groups) if group[0].endswith(" 10500073")]
    if (len(traps) != 4 or len(returns) != 4 or waits != ([] if responses else [trap - 1 for trap in traps[1::2]])
            or any(groups[i][-1] != "T 1 7" for i in traps)):
        raise ValueError("wrong wait or interrupt population")
    vector, = (row.split()[2] for row in program.golden if row.startswith("C 305 "))
    for trap, ret in zip(traps, returns, strict=True):
        if (trap == 0 or not trap < ret < len(groups) - 1
                or headers[trap][3] != vector or headers[trap + 1][2] != vector
                or int(headers[trap][2], 16) != int(headers[trap - 1][2], 16) + 4
                or headers[trap][4] != "00000000" or headers[ret][3] != headers[trap][2]
                or groups[trap][0].split()[1] != groups[ret + 1][0].split()[1]
                or groups[trap][1] != "C 344 0000000000000000"
                or "C 344 0000000000000080" not in groups[trap - 1]):
            raise ValueError("wrong wakeup vector, interrupted PC or pending state")
    return traps


def _check_wakeup(program: Program, capture: Capture) -> list[tuple[int, int]]:
    """Bind the physical timer, wait and handler edges to Sail retirement order."""
    expected = []
    for index, trap in enumerate(_wakeup_traps(program, capture, responses=False)):
        if index % 2:
            expected.append(("W", trap - 1))
        expected.extend((("E", trap - 1), ("T", trap), ("H", trap + 1)))
    previous = 0
    expiry = entry = 0
    delays = []
    for (kind, order), line in zip(expected, capture.timing, strict=True):
        _, event, clock, _ = line.split()
        edge = int(clock)
        if line != f"Q {kind} {edge} {order}" or edge <= previous:
            raise ValueError(f"unexpected wakeup timing: {line}")
        previous = edge
        if event == "E":
            expiry = edge
        elif event == "T":
            entry = edge
        elif event == "H":
            delays.append((entry - expiry, edge - expiry))
    return delays


def _timer_edge(events: Iterator[str], kind: str, order: int) -> int:
    line = next(events, "")
    if len(line.split()) != 4:
        raise ValueError(f"missing timer response {kind} at {order}")
    clock = int(line.split()[2])
    if line != f"Q {kind} {clock} {order}":
        raise ValueError(f"unexpected timer response: {line}")
    return clock


def _check_timer_faults(program: Program, capture: Capture, clint: int,
                        delay: int) -> list[tuple[int, int, int, int]]:
    """Bind each failed AXI reply to both handlers and measure from actual comparator expiry."""
    if not 0 <= delay < _GRANT_PERIOD or not program.faults:
        raise ValueError("invalid fault response sweep")
    transfers = _timer_transfers(program, capture, [fault.cause for fault in program.faults])
    groups = list(trace.instruction_groups(program.golden))
    events = iter(capture.timing)
    previous = 0
    delays = []
    for index, fault in enumerate(program.faults):
        (sync, resume), (timer, finish) = transfers[2 * index:2 * index + 2]
        saved_enable = 128 if index >= len(program.faults) // 2 else 0
        if (sync < 2 or groups[sync - 2][-1] != f"W {clint + 0xbff8:016X} 8 0 0000000000000000" or
                groups[sync - 1][-1] != f"W {clint + 0x4000:016X} 8 0 0000000000000005" or
                f"C 343 {fault.address:016X}" not in groups[sync] or
                f"C 300 {saved_enable:016X}" not in groups[sync]):
            raise ValueError("wrong timer setup, fault address or saved interrupt enable")
        offered = _timer_edge(events, "A", sync)
        expiry = _timer_edge(events, "E", sync)
        reply = _timer_edge(events, "R", sync)
        trap = _timer_edge(events, "F", sync)
        handler = _timer_edge(events, "H", sync + 1)
        returned = _timer_edge(events, "M", resume)
        interrupt = _timer_edge(events, "T", timer)
        entry = _timer_edge(events, "H", timer + 1)
        done = _timer_edge(events, "M", finish)
        if (not previous < offered < expiry or reply != expiry + delay or
                not reply <= trap < handler < returned < interrupt < entry < done or
                trap != reply + (2 if fault.cause == 5 else 0)):
            raise ValueError("wrong fault response or deferred interrupt timing")
        delays.append((reply - expiry, trap - expiry, interrupt - expiry, entry - expiry))
        previous = done
    if next(events, None) is not None:
        raise ValueError("extra fault response events")
    return delays


def _check_responses(program: Program, capture: Capture, clint: int, phase: int) -> list[tuple[int, int, int]]:
    """Measure expiry to store retirement, trap entry and first handler retirement."""
    traps = _wakeup_traps(program, capture, responses=True)
    compare, counter = clint + 0x4000, clint + 0xbff8
    writes = [(i, int(row.split()[1], 16), int(row.split()[-1], 16))
              for i, group in enumerate(trace.instruction_groups(program.golden))
              for row in group if row.startswith("W ") and int(row.split()[1], 16) != program.tohost]
    if (not 0 <= phase < _GRANT_PERIOD or
            [(a, d) for _, a, d in writes] != [(compare, 0), (counter, 0), (compare, 6), (counter, 6)] * 2 or
            [order + 1 for index, (order, _, _) in enumerate(writes) if index % 4 in (0, 3)] != traps):
        raise ValueError("wrong timer response workload")
    events = iter(capture.timing)

    previous = 0
    delays = []
    for index, (order, _, _) in enumerate(writes):
        acceptance = _timer_edge(events, "A", order)
        if acceptance <= previous:
            raise ValueError("timer store accepted out of order")
        if index % 4 in (1, 2):
            previous = _timer_edge(events, "R", order)
            if previous != acceptance + 1:
                raise ValueError("unexpected stall on timer setup")
            continue
        expiry = _timer_edge(events, "E", order)
        reply = _timer_edge(events, "R", order)
        entry = _timer_edge(events, "T", order + 1)
        previous = _timer_edge(events, "H", order + 2)
        if (expiry != acceptance + 1 or reply != expiry + (phase - expiry) % _GRANT_PERIOD or
                entry != reply + 1 or previous <= entry):
            raise ValueError("wrong timer expiry, response phase or interrupt timing")
        delays.append((reply - expiry, entry - expiry, previous - expiry))
    if next(events, None) is not None:
        raise ValueError("extra timer response events")
    return delays


def _check_traps(program: Program, capture: Capture) -> None:
    """Require the actual vector and each return to link the observed retirements."""
    _check_memory(program, capture)
    headers = [row.split() for row in capture.wire.decode("ascii").splitlines() if row.startswith("P ")]
    expected = [line for line in program.golden if line.startswith("T ")]
    causes = [fault.cause for fault in program.faults] if program.faults else [28] * 6 + [4, 2, 2]
    if program.name == "authority":
        causes = [28] * 6
    if program.name == "memory-model":
        causes = [2]
    if program.name == "boot-fixture":
        causes = [11]
    if program.name == "counters":
        words = _counter_words()
        causes = [2] * len(words)
        if [int(row[4], 16) for row in headers if row[5] == "1"] != words:
            raise ValueError("unexpected counter instruction or order")
    if program.name == "identifiers":
        causes = [2] * (len(_IDENTIFIERS) * len(_CSR_OPS)) + [28, 2] * len(_IDENTIFIERS) + [28, 28]
        expected_words = [dialect.encode(op, [6, dialect.CSRS[csr], 1 if op.endswith("i") else 5], 0)
                          for csr in _IDENTIFIERS for op in _CSR_OPS]
        for csr in (*_IDENTIFIERS, "mstatus"):
            expected_words.extend((dialect.encode("csrrs", [7, dialect.CSRS[csr], 0], 0),
                                   dialect.encode("csrrw", [6, dialect.CSRS[csr], 5], 0)))
        if [int(row[4], 16) for row in headers if row[5] == "1"] != expected_words:
            raise ValueError("unexpected identifier or authority faults")
    if expected != [f"T 0 {cause}" for cause in causes]:
        raise ValueError("unexpected trap population")
    grant, = (row.split()[3] for row in program.golden if row.startswith("S 28 1 "))
    vector = f"{int(grant, 16) & ((1 << 36) - 1):016X}"
    resume = None
    returns = 0
    for current, successor in pairwise(headers):
        _, _, pc, target, word, trap, _ = current
        if trap == "1":
            if resume is not None or target != vector or successor[2] != vector:
                raise ValueError("unexpected synchronous trap target")
            resume = int(pc, 16) + 4
        elif word == "30200073":
            if resume != int(target, 16) or target != successor[2]:
                raise ValueError("unexpected handler return")
            resume = None
            returns += 1
    if resume is not None or returns != len(expected):
        raise ValueError("incomplete handler return")


def _revocation_source(source: str) -> str:
    """Retain [cap-revoke](../../corpus/cap-revoke.s) through the ordinary data checks."""
    markers = list(differential.CHECK_RE.finditer(source))
    if [int(mark[1]) for mark in markers] != [*range(1, 10), 0]:
        raise ValueError("cap-revoke lacks the expected phase boundaries")
    # Re-store the interior cursor after publication to exercise forwarding
    # under a live bit. The original store drains before the device grant.
    prefix = source[:markers[8].start()]
    witness = "lc      c16, 8(c11)"
    if prefix.count(witness) != 1:
        raise ValueError("missing interior-cursor load")
    prefix = prefix.replace(witness, f"sc      c15, 8(c11)\n        {witness}")
    return prefix + "\n        sd      zero, 0(c13)\n" + source[markers[-1].start():]


def _revocation(lane: env.Environment, output: Path) -> Program:
    _member(lane, output, "cap-revoke")
    source = _revocation_source((lane.root / "corpus/cap-revoke.s").read_text(encoding="utf-8"))
    assembler = asm.Assembler(source, "revocation.s")
    program = _sail(lane, output, "revocation", assembler, record_sites=True)
    observed = capability_traffic.observe("cap-revoke", program.golden, assembler.sites)
    base = config.integer(lane.profile, "platform", "revocation", "base")
    interval = config.integer(lane.profile, "platform", "revocation", "interval_base")
    if base is None or interval is None:
        raise ValueError("missing revocation geometry")
    word, bit = divmod((assembler.symbols["arena"] - interval) // 8, 64)
    bitmap = base + word * 8
    mmio = [line for line in program.golden if line.startswith((f"W {bitmap:016X} ", f"R {bitmap:016X} "))]
    mask = 1 << bit
    expected = [("W", mask), ("R", mask), ("W", 0), ("R", 0),
                ("W", mask), ("W", 0), ("W", mask), ("W", 0)]
    if (mmio != [f"{kind} {bitmap:016X} 8 0 {value:016X}" for kind, value in expected]
            or observed.filtered_loads != 2 or observed.tagged_loads != 3):
        raise ValueError("unexpected revocation publication, readback or tag population")
    return replace(program, bitmap=bitmap)


def _check_memory(program: Program, capture: Capture) -> None:
    """Check the entire retirement frame and each independently sampled post-write register."""
    verdict = rtltrace.compare_normalized_v2(program.golden, capture.wire.splitlines(keepends=True))
    if verdict.hart != 0 or not verdict.complete:
        raise ValueError(f"{program.name} comparison: {verdict.line()}")
    loads = [(order, group) for order, group in enumerate(trace.instruction_groups(program.golden))
             if any(line.startswith("R ") for line in group)]
    for (order, group), sample in zip(loads, capture.samples, strict=True):
        if len(group) != 3 or not group[2].startswith("X "):
            raise ValueError(f"missing load destination at {order}")
        _, rd, tag, bits = group[2].split()
        if (sample.order, sample.destination, sample.delivered) != (order, int(rd), int(tag + bits, 16)):
            raise capability_observer.LoadMismatchError(order, "register delivery")


def _fence_source() -> str:
    """Contrast the same store and same consumer on both sides of each barrier."""
    lines = [".text", ".globl _start", "_start:", "cmove c8, c1", "li t0, scratch",
             "csetaddr c10, c8, t0"]
    for barrier in ("fence.t", "fence.tso", "fence r, w", "fence o, i", "fence w, r"):
        lines.extend(("sc c8, 0(c10)", barrier, "lc c11, 0(c10)", "cseqx t0, c11, c8", "beqz t0, fail"))
    lines.extend(("li t0, 1", "j exit", "fail:", "li t0, 3", "exit:", "li t1, tohost",
                  "csetaddr c31, c8, t1", "sd t0, 0(c31)", "halt:", "j halt",
                  ".data", ".align 3", "tohost:", ".dword 0", "scratch:", ".dword 0"))
    return "\n".join(lines) + "\n"


def _check_fences(program: Program, capture: Capture, budget: int, release_age: int) -> None:
    if program.name == "memory-model":
        _check_traps(program, capture)
    else:
        _check_memory(program, capture)
    expected = []
    pending = False
    for order, group in enumerate(trace.instruction_groups(program.golden)):
        _, pc, bits = group[0].split()
        word = int(bits, 16)
        if _drains(word):
            expected.append((f"G {order} {pc} {bits}", word == 0x400F, pending))
            pending = False
        if any(record.startswith("W ") for record in group):
            pending = True
    if sum(temporal for _, temporal, _ in expected) != 1:
        raise ValueError("missing unique temporal fence")
    for (event, temporal, occupied), observed in zip(expected, capture.timing, strict=True):
        identity, ticks = observed.rsplit(" ", 1)
        if (identity != event or int(ticks) < 1 or (temporal and int(ticks) != budget)
                or (occupied and release_age and int(ticks) < release_age + 2)):
            raise ValueError(f"incorrect drain at {event}: {observed}")


def _stop_prefix(program: Program, mode: str) -> tuple[list[str], str, list[str]]:
    """The first buffered store or first handler entry ends the matched Sail prefix."""
    if mode not in ("late", "nested", "starve"):
        raise ValueError("unknown scalar stop control")
    groups = list(trace.instruction_groups(program.golden))
    prefix: list[str] = []
    for current, successor in pairwise(groups):
        prefix.extend(current)
        pc = successor[0].split()[1]
        if mode in ("late", "starve") and len(current) == 2 and current[1].startswith("W "):
            _, address, width, tag, _ = current[1].split()
            if (width, tag) != ("8", "1") or int(address, 16) == program.tohost:
                raise ValueError("expected a tagged SRAM store")
            if mode == "starve":
                if int(successor[0].split()[2], 16) != 0x400F:
                    raise ValueError("expected temporal fence after tagged store")
                return prefix, pc, [current[1], f"B {address}"]
            return prefix, pc, [current[1], f"STOP LATE {address}"]
        if mode == "nested" and current[-1] == "T 0 28":
            return prefix, pc, []
    raise ValueError(f"missing {mode} boundary")


def _check_stop(prefix: list[str], successor: str, expected: list[str], log: str, wire: bytes) -> None:
    """Check the complete pre-stop frame, final successor and physical transfer disposition."""
    events = [row for row in log.upper().splitlines() if not row.startswith(("F ", "REPLAY ", "- "))]
    if events != expected:
        raise ValueError(f"unexpected stop events: {events}")
    frame = rtltrace.decode_v2(wire)
    if frame.hart != 0 or frame.records != prefix:
        raise ValueError("unexpected retirement before fail-stop")
    headers = [row.split() for row in wire.decode("ascii").splitlines() if row.startswith("P ")]
    if headers[-1][3] != successor:
        raise ValueError("wrong successor at fail-stop")


def _stop_control(binary: Path, output: Path, program: Program, mode: str, *,
                  source: str = "", word: str = "", budget: int = 0) -> dict[str, object]:
    prefix, pc, expected = _stop_prefix(program, mode)
    case = output / f"{program.name}-{mode}{word}"
    case.mkdir()
    args = [str(binary), f"+{mode}"]
    if mode == "starve":
        expected.append(f"STOP FENCE {pc} {budget}")
        args.append("+forward")
    if mode == "nested":
        # Replace only the first handler instruction by a faulting word
        # already witnessed on the live, non-nested Sail path.
        marker = "handler:\n        csrr    t4, mstatus\n"
        if source.count(marker) != 1:
            raise ValueError("missing trap handler entry")
        variant = source.replace(marker, f"handler:\n        .word   0x{word}\n")
        changed = asm.Assembler(variant, "nested.s")
        sections, symbols, entry = changed.assemble()
        if symbols["handler"][1] != int(pc, 16):
            raise ValueError("nested control moved the trap vector")
        program = replace(program, elf=image.elf_bytes(sections, symbols, entry))
        expected = [f"STOP NESTED {pc} {int(word, 16):016X}"]
        args.append("+traps")
    _install(program, case)
    done = subprocess.run(args, cwd=case, capture_output=True, text=True, check=False, timeout=30)
    log = done.stdout + done.stderr
    (case / "check.log").write_text(log, encoding="utf-8")
    if done.returncode:
        raise ValueError(f"{case.name} simulation failed:\n{log}")
    wire = (case / "rtl.frame").read_bytes()
    _check_stop(prefix, pc, expected, log, wire)
    return {"elf_sha256": receipts.digest_bytes(program.elf), "frame_sha256": receipts.digest_bytes(wire),
            "frame": wire.decode("ascii").splitlines(), "stop": expected[-1],
            "bus": [line for line in log.splitlines() if not line.startswith("- ")]}


def _monitor_controls(binary: Path, output: Path, program: Program, args: tuple[str, ...],
                      controls: dict[str, str]) -> dict[str, str]:
    """The live core must reach the intended monitor for each override."""
    for mode, message in controls.items():
        case = output / mode
        case.mkdir()
        _install(program, case)
        done = subprocess.run([str(binary), *args, f"+{mode}"],
                              cwd=case, capture_output=True, text=True, check=False, timeout=30)
        log = done.stdout + done.stderr
        (case / "check.log").write_text(log, encoding="utf-8")
        if not done.returncode or log.count(message) != 1:
            raise ValueError(f"{program.name} control {mode} failed: {log}")
    return controls


def _device_controls(binary: Path, output: Path, program: Program) -> dict[str, str]:
    """Exercise the live pipeline at the first mapped store in the reference."""
    events = _expected_transfers(program, False)
    index = next(i for i, event in enumerate(events) if event.startswith("D "))
    fault = events[index].replace("D ", "FAULT ", 1)
    early = "device store retired before successful response"
    for mode in ("deny", "early"):
        case = output / f"{program.name}-{mode}"
        case.mkdir()
        _install(program, case)
        done = subprocess.run([str(binary), f"+{mode}"], cwd=case, capture_output=True,
                              text=True, check=False, timeout=30)
        log = done.stdout + done.stderr
        (case / "check.log").write_text(log, encoding="utf-8")
        if mode == "deny":
            transfers = [line for line in log.upper().splitlines()
                         if not line.startswith(("F ", "REPLAY ", "- "))]
            if done.returncode or transfers != [*events[:index - 1], fault]:
                raise ValueError(f"denied store control failed: {log}")
        elif not done.returncode or log.count(early) != 1:
            raise ValueError(f"premature retirement control failed: {log}")
    return {"deny": fault, "early": early}


def run(root: Path, work: Path, *, integer: bool, memory: bool = False, models: bool = False,
        prediction: bool = False, capabilities: bool = False, client: bool = False, boot_fixture: bool = False,
        traps: bool = False, device_window: tuple[int, int] | None = None) -> tuple[Path, dict[str, object]]:
    """Compare the selected workloads and seed both kinds of restricted-load failure."""
    binary = work / "obj_dir/scalar-run"
    binary_hash = receipts.digest(binary)
    output = Path(tempfile.mkdtemp(prefix="execution-", dir=work))
    print(f"Scalar execution under {output}")
    results: dict[str, object] = {}
    stops: dict[str, object] = {}

    def record(name: str, program: Program, capture: Capture, diagnosis: str) -> None:
        results[name] = {
            "elf_sha256": receipts.digest_bytes(program.elf),
            "frame_sha256": receipts.digest_bytes(capture.wire),
            "reference_records": len(program.golden),
            "reference_sha256": trace.CommitDigest(program.golden).hexdigest(),
            "frame": capture.wire.decode("ascii").splitlines(),
            "bus": [line for line in (output / name / "check.log").read_text(encoding="utf-8").splitlines()
                    if not line.startswith("- ")],
            "retired": rtltrace.decode_v2(capture.wire).retired,
            "samples": [asdict(sample) for sample in capture.samples],
            "verdict": diagnosis,
        }

    for name in ("tagged", "filtered", "adjacent"):
        program = _program(root, name)
        if name == "tagged":
            stops["late"] = _stop_control(binary, output, program, "late")
            print("PASS fail-stop: denied retired capability store")
        for route in ("bank", "forwarded"):
            label = f"{name}-{route}"
            forwarded = route == "forwarded"
            capture = _simulate(binary, output / label, program, forwarded)
            capability_observer.compare(program.golden, capture.wire, capture.samples)
            record(label, program, capture, "matched")
            print(f"PASS {label}: {len(program.golden)} records, {len(capture.samples)} loads")
            if name == "filtered":
                for sample in capture.samples:
                    for fault in ("probe", "delivery"):
                        control = f"{label}-{fault}-{sample.order}"
                        changed = _simulate(binary, output / control, program, forwarded,
                                            f"+{fault}={sample.order}")
                        verdict = _check_control(program, capture, changed, fault, sample.order)
                        record(control, program, changed, verdict)
                        print(f"PASS {control}: detected {verdict} mismatch")
    simulator = None
    model_comparison = None
    device_inputs = None
    store_controls = None
    fence_controls = None
    timer_controls = None
    scan = None
    client_output = None
    fixture = None
    if (integer or memory or models or prediction or capabilities or traps or client
            or boot_fixture or device_window is not None):
        lane = env.load()
        simulator = receipts.digest(lane.simulator)
        if boot_fixture:
            program, capture, fixture = _boot_fixture(lane, binary, output)
            record(program.name, program, capture, "matched")
            print(f"PASS boot fixture: {fixture['loaded_bytes']} bytes, {len(program.golden)} records, "
                  "detected changed, omitted and tagged writes and reset before release")
        if client:
            program = _member(lane, output, "gallina-hello")
            terminal = (output / f"{program.name}.terminal.log").read_bytes()
            _client_output(program, terminal)
            capture = _simulate(binary, output / program.name, program, False, "+client")
            _check_memory(program, capture)
            _client_output(program, capture.terminal)
            record(program.name, program, capture, "matched")
            client_output = {"sail_hex": terminal.hex(), "rtl_hex": capture.terminal.hex(),
                             "refused_hex": _client_controls(binary, output, program, capture)}
            print(f"PASS {program.name}: {len(program.golden)} records, {len(capture.samples)} loads, "
                  f"{len(terminal)} terminal bytes, caught omitted and changed output")
        if device_window is not None:
            program = _device_program(lane, output, *device_window)
            capture = _simulate(binary, output / program.name, program, False)
            _check_memory(program, capture)
            if {sample.source for sample in capture.samples} != {"dtb", "uart", "block"}:
                raise ValueError("missing device load")
            record(program.name, program, capture, "matched")
            device_inputs = {"dtb_sha256": receipts.digest(output / "tree.dtb"),
                             "source_sha256": receipts.digest(output / "devices.s"),
                             "rom_and_medium_sha256": receipts.digest_bytes(program.devices)}
            print(f"PASS devices: {len(program.golden)} records, {len(capture.samples)} loads, "
                  f"{len(program.backend)} physical effects")
        if prediction:
            scan = _scan_predictions(binary, output)
            print(f"PASS frontend scan: {scan['checked']} predictions, detected forced taken history")
            source = _prediction_source()
            (output / "prediction.s").write_text(source, encoding="ascii")
            program = _sail(lane, output, "prediction", asm.Assembler(source, "prediction.s"))
            capture = _simulate(binary, output / program.name, program, False, "+prediction")
            _check_memory(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS prediction: {len(program.golden)} records, "
                  f"{len(_prediction_events(program)) // 2} predictions and resolutions")
        if traps:
            source = _csr_source()
            (output / "csr.s").write_text(source, encoding="ascii")
            for program in (_member(lane, output, "zicond-csr"),
                            _sail(lane, output, "csr", asm.Assembler(source, "csr.s"))):
                capture = _simulate(binary, output / program.name, program, False, "+traps")
                _check_memory(program, capture)
                record(program.name, program, capture, "matched")
                print(f"PASS {program.name}: {len(program.golden)} records")
            source = _identifier_source()
            (output / "identifiers.s").write_text(source, encoding="ascii")
            program = _sail(lane, output, "identifiers", asm.Assembler(source, "identifiers.s"))
            capture = _simulate(binary, output / program.name, program, False, "+traps")
            _check_traps(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS identifiers: {len(program.golden)} records")
            source = _counter_source()
            (output / "counters.s").write_text(source, encoding="ascii")
            program = _sail(lane, output, "counters", asm.Assembler(source, "counters.s"))
            capture = _simulate(binary, output / program.name, program, False, "+traps", "+counters")
            _check_traps(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS counters: {len(program.golden)} records, {len(_counter_words())} illegal accesses")
            program = _member(lane, output, "cap-trap")
            capture = _simulate(binary, output / program.name, program, False, "+traps")
            _check_traps(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS cap-trap: {len(program.golden)} records")
            source = _trap_source((root / "corpus/cap-trap.s").read_text(encoding="utf-8"))
            (output / "traps.s").write_text(source, encoding="utf-8")
            program = _sail(lane, output, "traps", asm.Assembler(source, "traps.s"))
            capture = _simulate(binary, output / program.name, program, False, "+traps")
            _check_traps(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS traps: {len(program.golden)} records")
            words = [group[0].split()[2] for group in trace.instruction_groups(program.golden)
                     if group[-1] == "T 0 2"]
            if len(set(words)) != 2:
                raise ValueError("missing distinct illegal CSR and instruction controls")
            for word in words:
                stops[f"nested-{word}"] = _stop_control(binary, output, program, "nested", source=source, word=word)
                print(f"PASS nested trap {word}: first trap preserved, core stopped")
            authority = _authority_source(source)
            (output / "authority.s").write_text(authority, encoding="utf-8")
            program = _sail(lane, output, "authority", asm.Assembler(authority, "authority.s"))
            capture = _simulate(binary, output / program.name, program, False, "+traps")
            _check_traps(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS authority: {len(program.golden)} records")
            uart = config.integer(lane.profile, "platform", "uart", "base")
            size = config.integer(lane.profile, "platform", "uart", "size")
            if uart is None or size is None:
                raise ValueError("missing UART geometry")
            source, faults = _access_fault_source(source, uart, size)
            (output / "access.s").write_text(source, encoding="utf-8")
            program = replace(_sail(lane, output, "access", asm.Assembler(source, "access.s")), faults=faults)
            capture = _simulate(binary, output / program.name, program, False, "+traps", "+access")
            _check_traps(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS access: {len(program.golden)} records, {len(faults)} access faults")
            clint = config.integer(lane.profile, "platform", "clint", "base")
            if clint is None:
                raise ValueError("missing CLINT geometry")
            compare = clint + 0x4000
            source = _timer_source(compare)
            (output / "timer.s").write_text(source, encoding="ascii")
            program = replace(_sail(lane, output, "timer", asm.Assembler(source, "timer.s")),
                              device_paths={compare: 6})
            capture = _simulate(binary, output / program.name, program, False, "+traps", "+timer")
            _check_timer(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS timer: {len(program.golden)} records")
            source = _wakeup_source(clint)
            (output / "wakeup.s").write_text(source, encoding="ascii")
            program = replace(_sail(lane, output, "wakeup", asm.Assembler(source, "wakeup.s")),
                              device_paths={compare: 6, clint + 0xbff8: 6})
            capture = _simulate(binary, output / program.name, program, False, "+traps", "+timer", "+wake")
            delays = _check_wakeup(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS wakeup: {len(program.golden)} records, clocks to trap and handler {delays}")
            source = _wakeup_source(clint, responses=True)
            (output / "responses.s").write_text(source, encoding="ascii")
            program = replace(_sail(lane, output, "responses", asm.Assembler(source, "responses.s")),
                              device_paths={compare: 6, clint + 0xbff8: 6})
            response_delays = []
            for phase in range(_GRANT_PERIOD):
                label = f"responses-{phase}"
                capture = _simulate(binary, output / label, program, False, "+traps", "+timer", "+wake",
                                    f"+response={phase}")
                response_delays.extend(_check_responses(program, capture, clint, phase))
                record(label, program, capture, "matched")
            if {reply for reply, _, _ in response_delays} != set(range(_GRANT_PERIOD)):
                raise ValueError("timer response sweep missed a stall length")
            print(f"PASS timer responses: {_GRANT_PERIOD} phases, {len(response_delays)} interrupts, "
                  f"maximum clocks to reply, trap and handler {tuple(map(max, zip(*response_delays, strict=True)))}")
            source, faults = _timer_fault_source(clint, uart, size)
            (output / "timer-faults.s").write_text(source, encoding="ascii")
            program = replace(_sail(lane, output, "timer-faults", asm.Assembler(source, "timer-faults.s")),
                              device_paths={compare: 6, clint + 0xbff8: 6}, faults=faults)
            fault_delays = []
            fault_args = ("+traps", "+timer", "+wake", "+access")
            for delay in range(_GRANT_PERIOD):
                label = f"timer-faults-{delay}"
                capture = _simulate(binary, output / label, program, False, *fault_args, f"+fault_delay={delay}")
                fault_delays.extend(_check_timer_faults(program, capture, clint, delay))
                record(label, program, capture, "matched")
            timer_controls = _monitor_controls(binary, output, program, (*fault_args, "+fault_delay=2"),
                                               {"drop_pending": "bad timer transition during access fault"})
            print(f"PASS timer faults: {_GRANT_PERIOD} delays, {len(fault_delays)} faults and interrupts, "
                  "maximum clocks to reply, fault, interrupt and handler "
                  f"{tuple(map(max, zip(*fault_delays, strict=True)))}")
        members = ["base-integer", "mul-div", "bitmanip"] if integer else []
        if capabilities:
            members.extend(("cap-inspect", "cap-derive", "cap-control", "cap-select"))
            source = _register_source()
            (output / "registers.s").write_text(source, encoding="ascii")
            program = _sail(lane, output, "registers", asm.Assembler(source, "registers.s"))
            capture = _simulate(binary, output / program.name, program, False)
            _check_memory(program, capture)
            record(program.name, program, capture, "matched")
            print(f"PASS registers: {len(program.golden)} records")
        for name in members:
            program = _member(lane, output, name)
            capture = _simulate(binary, output / name, program, False)
            _check_memory(program, capture)
            print(f"PASS {name}: {len(program.golden)} records")
            record(name, program, capture, "matched")
        if memory:
            budget = config.integer(lane.profile, "timing", "switch", "c", "fence_t_cycles")
            if budget is None or budget < 1:
                raise ValueError("invalid temporal fence budget")
            source = _fence_source()
            (output / "fence-stores.s").write_text(source, encoding="ascii")
            stores = _sail(lane, output, "fence-stores", asm.Assembler(source, "fence-stores.s"))
            ordering = _member(lane, output, "memory-model")
            for program in (ordering, stores):
                for route, age in (("bank", 0), ("delayed", 8), ("deadline", budget - 2)):
                    label = f"{program.name}-{route}"
                    capture = _simulate(binary, output / label, program, age != 0, "+traps", "+fences",
                                        f"+release_age={age}")
                    _check_fences(program, capture, budget, age)
                    print(f"PASS {label}: {len(program.golden)} records, {len(capture.timing)} drains")
                    record(label, program, capture, "matched")
            stops["starve"] = _stop_control(binary, output, stores, "starve", budget=budget)
            fence_controls = _monitor_controls(binary, output, ordering, ("+fences", "+traps", "+forward"),
                                               {"ignore_fifo": "fence retired with outstanding stores",
                                                "short_pad": "temporal fence missed its padded edge"})
            print(f"PASS temporal fence: stopped at {budget} cycles, caught early retirement and ignored FIFO")
            for program in (_member(lane, output, "base-memory"), _revocation(lane, output)):
                for route in ("bank", "forwarded"):
                    label = f"{program.name}-{route}"
                    capture = _simulate(binary, output / label, program, route == "forwarded")
                    _check_memory(program, capture)
                    print(f"PASS {label}: {len(program.golden)} records, {len(capture.samples)} loads")
                    record(label, program, capture, "matched")
                if program.bitmap is not None:
                    store_controls = _device_controls(binary, output, program)
                    print("PASS mapped stores: precise denied write fault, detected early retirement")
                    paths: set[str] = set()
                    for phase in range(_GRANT_PERIOD):
                        label = f"{program.name}-phase-{phase}"
                        capture = _simulate(binary, output / label, program, False, phase=phase)
                        _check_memory(program, capture)
                        paths.update(sample.source for sample in capture.samples)
                        record(label, program, capture, "matched")
                    if paths != {"bank", "forwarded", "bitmap"}:
                        raise ValueError("scheduled revocation missed a load path")
                    print(f"PASS scheduled revocation: {_GRANT_PERIOD} phases, all load paths")
        if models:
            model_comparison = bmc_vectors.compare_scalar(lane, binary, output / "models")
        if receipts.digest(lane.simulator) != simulator:
            raise ValueError("Sail simulator changed during comparison")
    if receipts.digest(binary) != binary_hash:
        raise ValueError("RTL simulator changed during comparison")
    return output / "report.json", {
        "schema": "vos.scalar-execution/1", "simulator_sha256": simulator, "binary_sha256": binary_hash,
        "reference": _CAPTURE, "report_sha256": receipts.digest(root / _CAPTURE / "report.json"),
        "runs": results, "model_comparison": model_comparison, "prediction_scan": scan,
        "store_controls": store_controls, "device_inputs": device_inputs, "fail_stop": stops,
        "fence_controls": fence_controls, "timer_controls": timer_controls, "client_output": client_output,
        "boot_fixture": fixture,
    }
