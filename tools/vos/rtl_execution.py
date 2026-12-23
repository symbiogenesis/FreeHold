# SPDX-License-Identifier: Apache-2.0
"""[First capability comparison](../../docs/assurance/rtl-cosimulation-harness.md#first-capability-comparison)."""

import json
import subprocess
import tempfile
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from vos import (
    asm,
    capability_observer,
    capability_traffic,
    differential,
    env,
    image,
    jsonutil,
    receipts,
    retained_evidence,
    rtltrace,
    trace,
)

_CAPTURE = "docs/implementation/retained-evidence/r2-capability-observer-20261212"


@dataclass(frozen=True)
class Program:
    name: str
    elf: bytes
    tohost: int
    halt: int
    golden: list[str]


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
    sections, symbols, entry = assembler.assemble()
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
    with (case / "image.txt").open("w", encoding="ascii") as stream:
        print(f"{elf.entry:x} {program.tohost:x}", file=stream)
        for segment in elf.segments:
            if segment.address % 8:
                raise ValueError("misaligned segment")
            for i in range(0, len(segment.data), 8):
                data = int.from_bytes(segment.data[i:i + 8], "little")
                print(f"{segment.address + i:x} {data:x}", file=stream)


def _check_fetches(program: Program, fetched: list[str]) -> None:
    """For these programs each taken forward conditional first fetches its fall-through."""
    code = image.ExecutableImage(tuple(sorted(
        (segment.address, segment.data) for segment in image.read_fixed_loads(program.elf).segments
        if segment.flags & image.PF_X)))
    expected: list[str] = []
    fallthrough = None
    for record in program.golden:
        if not record.startswith("I "):
            continue
        _, address, bits = record.split()
        pc, word = int(address, 16), int(bits, 16)
        if fallthrough is not None and pc != fallthrough:
            predicted = code.word(fallthrough)
            if predicted is None:
                raise ValueError("predicted fetch out of bounds")
            expected.append(f"I {fallthrough:016X} {predicted:08X}")
        expected.append(record)
        fallthrough = pc + 4 if word & 0x8000007F == 0x63 else None
    # The final self-loop can be fetched while the already committed exit store drains.
    halt = f"I {program.halt:016X} 0000006F"
    if (code.word(program.halt) != 0x6F or fetched[:len(expected)] != expected
            or any(line != halt for line in fetched[len(expected):])):
        raise ValueError("fetched words differ from the canonical success path")


def _observations(program: Program, log: str, forwarded: bool) -> list[capability_observer.Sample]:
    """Check independent fetch, store, response and HTIF events through the final bus reply."""
    transfers: list[str] = []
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
        elif line.startswith(("W ", "B ", "EXIT ")):
            transfers.append(line)
        elif line.startswith("L "):
            _, order, pc, path, addr, raw, rd, delivered = line.split()
            if path != str(int(forwarded)):
                raise ValueError("wrong SRAM response path")
            samples.append(capability_observer.Sample(
                int(order), int(pc, 16), "forwarded" if forwarded else "bank",
                int(addr, 16), int(raw, 16), int(rd), int(delivered, 16)))
        elif line and not line.startswith("- "):
            raise ValueError(f"unexpected simulation output: {line}")
    expected = []
    for record in program.golden:
        if record.startswith("W "):
            expected.extend((record, f"B {record.split()[1]}"))
    if replay is not None or transfers != [*expected, f"EXIT {program.tohost:016X}"]:
        raise ValueError("bus stores, successful replies or HTIF exit differ from the reference")
    _check_fetches(program, fetched)
    return samples


@dataclass(frozen=True)
class Capture:
    wire: bytes
    samples: list[capability_observer.Sample]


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
              *args: str) -> Capture:
    case.mkdir()
    _install(program, case)
    argv = [str(binary), *args]
    if forwarded:
        argv.append("+forward")
    done = subprocess.run(argv, cwd=case, capture_output=True, text=True, check=False, timeout=30)
    log = done.stdout + done.stderr
    (case / "check.log").write_text(log, encoding="utf-8")
    if done.returncode:
        raise ValueError(f"{case.name} simulation failed:\n{log}")
    samples = _observations(program, log, forwarded)
    return Capture((case / "rtl.frame").read_bytes(), samples)


def _integer(lane: env.Environment, output: Path, name: str) -> Program:
    from vos.cli import model

    corpus = differential.load(lane.root)
    member, = (row for row in corpus.members if row.name == name)
    source = corpus.source(member).read_text(encoding="utf-8")
    assembler = asm.Assembler(source, member.source)
    sections, symbols, entry = assembler.assemble()
    elf = output / f"{name}.elf"
    image.write_elf(elf, sections, symbols, entry)
    executable = elf.read_bytes()
    status, detail, records = model._run_member(lane, lane.profile, elf, 30)
    if status != "PASS" or records is None or executable != elf.read_bytes():
        raise ValueError(f"{name}: Sail execution failed {detail}")
    if (member.records != len(records) or trace.digest(records) != member.digest
            or member.checks != differential.count_checks(source)):
        raise ValueError(f"{name}: Sail manifest disagreement")
    return Program(name, executable, symbols["tohost"][1], symbols["halt"][1], records)


def run(root: Path, work: Path, *, integer: bool) -> tuple[Path, dict[str, object]]:
    """Run each ELF twice and independently seed both kinds of restricted-load failure."""
    binary = work / "obj_dir/scalar-run"
    binary_hash = receipts.digest(binary)
    output = Path(tempfile.mkdtemp(prefix="execution-", dir=work))
    print(f"Scalar execution under {output}")
    results: dict[str, object] = {}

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
    if integer:
        lane = env.load()
        simulator = receipts.digest(lane.simulator)
        for name in ("base-integer", "mul-div"):
            program = _integer(lane, output, name)
            capture = _simulate(binary, output / name, program, False)
            verdict = rtltrace.compare_normalized_v2(program.golden, capture.wire.splitlines(keepends=True))
            if verdict.hart != 0 or not verdict.complete:
                raise ValueError(f"{name} comparison: {verdict.line()}")
            print(f"PASS {name}: {len(program.golden)} records")
            record(name, program, capture, "matched")
        if receipts.digest(lane.simulator) != simulator:
            raise ValueError("Sail simulator changed during comparison")
    if receipts.digest(binary) != binary_hash:
        raise ValueError("RTL simulator changed during comparison")
    return output / "report.json", {
        "schema": "vos.scalar-execution/1", "simulator_sha256": simulator, "binary_sha256": binary_hash,
        "reference": _CAPTURE, "report_sha256": receipts.digest(root / _CAPTURE / "report.json"),
        "runs": results,
    }
