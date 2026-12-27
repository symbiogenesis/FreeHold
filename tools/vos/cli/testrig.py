#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The RVFI-DII rig: generate a DII stream, drive an executor, adjudicate, shrink.

CLI over the RVFI-DII wire format (`[vos/rvfi.py](../rvfi.py)`), stream generator
and adjudicator (`[vos/vengine.py](../vengine.py)`), RTL trace frame codec
(`[vos/rtltrace.py](../rtltrace.py)`), and bounded model-checking plan
(`[vos/bmc.py](../bmc.py)`).

Subcommands:
- `protocol`: print the RVFI-DII wire format and commit-trace correspondence (host-safe).
- `handshake`: negotiate RVFI-DII v2 with the curated emulator and retire one instruction.
- `run`: generate streams, drive the emulator, adjudicate against a seeded defect (or
  `--defect none`), and optionally shrink the first counterexample.
- `bridge`: drive one run with both RVFI-DII and `--trace-commit` enabled and compare them.
- `adapt`: compare an RTL trace frame against a golden commit trace from two files (host-safe).
- `carry`: re-encode the differential corpus's golden commit traces as RTL frames and
  verify round-trip adjudication and seeded field-mutation kills.
- `framesim`: build `[tools/rvfi-harness/](../../rvfi-harness)` under Verilator, qualify
  locked assertion policy controls, and verify synthetic, mutant-control, and corpus frames.
- `gpr-probe`: compare writes at the staged scalar register file with their version-2 records.
- `bmc-models`: simulate the replacement RVFI checks against register effects from Sail.
- `bmc-frontend`: exercise the integrated Yosys front end on a standalone property fixture.
- `bmc`: print the bounded model-checking smoke plan and instruction scope (host-safe).
"""

import argparse
import subprocess
import sys
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from itertools import batched
from pathlib import Path
from typing import IO, cast

from vos import (
    bmc,
    bmc_vectors,
    dialect,
    dialectgen,
    differential,
    env,
    receipts,
    rtl_width,
    rtltrace,
    rvfi,
    trace,
    vengine,
)
from vos.cli import rtl

type TestRigHandler = Callable[[argparse.Namespace], int]

NO_DEFECT = "none"


def _rule(title: str) -> None:
    print(f"\n=== {title} ===")


def cmd_protocol(args: argparse.Namespace) -> int:
    """Print the RVFI-DII wire format and commit-trace correspondence."""
    _rule("RVFI-DII, the instruction packet the engine sends")
    print(f"  {rvfi.DII_BYTES} bytes, little-endian: "
          f"[0-3] insn, [4-5] time, [6] cmd, [7] padding")
    print(f"  cmd {rvfi.CMD_END_OF_TRACE} EndOfTrace   reset registers, memory and the "
          f"PC to {vengine.ENTRY:#x}")
    print(f"  cmd {rvfi.CMD_INSTRUCTION} Instruction  execute the word in insn")
    print(f"  cmd {rvfi.CMD_SET_VERSION:#x} '{chr(rvfi.CMD_SET_VERSION)}'  select the wire "
          f"format, acknowledged by {rvfi.VERSION_REPLY!r} and the version")
    print(f"  an EndOfTrace carrying insn {rvfi.VERSION_PROBE:#x} 'VERS' is a version "
          f"probe: halt {rvfi.HALT_V1_ONLY} is v1 only, halt {rvfi.HALT_V2_CAPABLE} is v2")

    _rule("RVFI-DII, the execution packet the implementation returns")
    print(f"  v1  {rvfi.EXEC_V1_BYTES} bytes, one fixed structure")
    print(f"  v2  {rvfi.EXEC_V2_BYTES} bytes stating their own total, then "
          f"{rvfi.EXT_INTEGER_BYTES} bytes of {rvfi.MAGIC_INTEGER.decode()} and "
          f"{rvfi.EXT_MEMACCESS_BYTES} of {rvfi.MAGIC_MEMORY.decode()} where announced")
    print("  v1 cannot carry this profile's widening at all: it has no rd_tag field, "
          "and it truncates")
    print("  the 32-bit access masks to their byte halves, which is where the tag bit "
          "sits. Every")
    print("  loop here negotiates v2.")

    _rule("where the packet and the commit trace meet")
    for record, how in (
        ("I", "rvfi_order, rvfi_pc_rdata and rvfi_insn, one for one"),
        ("X", "rvfi_rd_addr, rvfi_rd_wdata and rvfi_rd_tag, where rd is not x0"),
        ("R", "rvfi_mem_addr, rvfi_mem_rdata and the byte run of rvfi_mem_rmask, "
              "with the tag one bit above it"),
        ("W", "the same three write fields, and the same tag bit"),
    ):
        print(f"  {record}  {how}")

    _rule("where they do not")
    for record, why in (
        ("S", "the packet has no field for the four capability registers outside the "
              "merged file; upstream declares the availability bit and implements no "
              "structure behind it"),
        ("C", "the same, for CSR writes"),
        ("T", "rvfi_trap is a boolean where the schema's record carries the cause"),
        ("R/W beyond the first",
         "the packet holds one memory access per instruction, so a block operation "
         "has no form in it: `rvfi_write` raises an internal error above sixteen "
         "bytes, which stops the emulator rather than narrowing the report"),
        ("order",
         "carried by both and compared by neither: it counts retires from a reset, "
         "so two executors entering differently disagree on it while agreeing on "
         "everything else"),
        ("rs1/rs2",
         "carried by the packet and never populated by this model, which fills the "
         "destination half of the integer extension and not the source half"),
    ):
        print(f"  {record:<21} {why}")

    _rule("the templates a stream is generated from")
    for template in vengine.TEMPLATES.values():
        print(f"  {template.name:<8} {template.what}")

    _rule("the defects a second executor is seeded with")
    for defect in vengine.DEFECTS.values():
        print(f"  {defect.name}")
        print(f"    is        {defect.what}")
        print(f"    needs     {defect.witness}")

    print("\nok protocol: the wire format above is what vos/rvfi.py encodes and decodes.")
    return 0


def _requirements(e: env.Environment) -> str | None:
    if not e.simulator.exists():
        return f"no simulator at {e.simulator}; run `run.py model build` first"
    if not e.profile.is_file():
        return f"no frozen profile at {e.profile}"
    return None


class _Run:
    """Manage a live emulator subprocess, its RVFI-DII socket session, and its log file."""

    def __init__(self, e: env.Environment, *, trace_commit: bool = False) -> None:
        self.log_path = e.log("testrig")
        self.trace_path = self.log_path.with_suffix(".trace")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        # Acquire the lane lock before opening output files in write mode so a
        # concurrent run cannot truncate an active trace.
        self._commit: list[str] | None = None
        self._trace_commit = trace_commit
        with ExitStack() as resources:
            resources.enter_context(env.hold_lock(self.log_path, "an RVFI-DII run"))
            self._log: IO[bytes] = resources.enter_context(self.log_path.open("wb"))
            if trace_commit:
                self.trace_path.write_bytes(b"")
            self.port = vengine.free_port()
            self.child = vengine.spawn(e.simulator, e.profile, self.port, self._log,
                                       trace_output=self.trace_path if trace_commit else None)
            self._resources = resources.pop_all()
        try:
            self.session = vengine.connect(self.port, self.child)
        except BaseException:
            self._reap()
            raise

    def _reap(self) -> None:
        try:
            try:
                self.child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait()
            if self._trace_commit:
                self._commit = self.trace_path.read_text(encoding="utf-8", errors="replace").splitlines()
        finally:
            self._resources.close()

    def close(self) -> None:
        try:
            self.session.close()
        finally:
            self._reap()

    def commit(self) -> list[str]:
        """Read the trace captured after child exit while this run still held the lock."""
        if self._commit is None:
            raise RuntimeError("no completed commit trace")
        return self._commit


def cmd_handshake(args: argparse.Namespace) -> int:
    """Negotiate with the curated emulator and report what it answered."""
    e = env.load()
    if (missing := _requirements(e)) is not None:
        print(missing, file=sys.stderr)
        return 1

    run = _Run(e)
    try:
        wire = run.session.negotiate()
        # Retire `addi x5, x0, 1` to verify instruction execution after negotiation.
        probe = 0x00100293
        packets = run.session.drive([probe])
    finally:
        run.close()

    print(f"port             {run.port}")
    print(f"wire format      v{wire}")
    print(f"packets          {len(packets)}")
    for packet in packets:
        print(f"  pc {packet.pc_rdata:#018x} insn {packet.insn:#010x} "
              f"mode {packet.mode} ixl {packet.ixl}")
        for record in rvfi.records(packet):
            print(f"    {record}")
    print(f"log              {run.log_path}")

    if wire != 2:
        print("the implementation offered only wire format 1, which cannot carry the "
              "capability widening", file=sys.stderr)
        return 1
    if not packets:
        print("the implementation retired nothing", file=sys.stderr)
        return 1
    print("ok handshake: the emulator speaks RVFI-DII v2 and retires an injected "
          "instruction.")
    return 0


def _report_divergence(verdict: trace.Verdict) -> None:
    divergence = verdict.divergence
    if divergence is None:
        return
    for record in verdict.agreed:
        print(f"          agreed    : {record}")
    print(f"          reference : {divergence[0]}")
    print(f"          candidate : {divergence[1]}")


@dataclass
class _Campaign:
    """Accumulated seed, instruction, record, and verdict counts across a `run` sweep."""

    seeds: int = 0
    instructions: int = 0
    compared: int = 0
    runs: int = 0
    reported: int = 0
    silent: list[int] = field(default_factory=list)
    spurious: list[int] = field(default_factory=list)


def cmd_run(args: argparse.Namespace) -> int:
    """Generate streams, drive them over a single emulator session, adjudicate, and shrink."""
    e = env.load()
    if (missing := _requirements(e)) is not None:
        print(missing, file=sys.stderr)
        return 1
    if args.defect != NO_DEFECT and args.defect not in vengine.DEFECTS:
        print(f"no defect {args.defect!r}; there are "
              f"{', '.join(vengine.DEFECTS)} and {NO_DEFECT}", file=sys.stderr)
        return 1

    defect = None if args.defect == NO_DEFECT else vengine.DEFECTS[args.defect]
    tally = _Campaign()
    first: tuple[int, list[int], list[int], trace.Verdict] | None = None

    run = _Run(e)
    try:
        wire = run.session.negotiate()
        if wire != 2:
            print("the implementation offered only wire format 1", file=sys.stderr)
            return 1

        def verdict_for(candidate: Sequence[int]) -> trace.Verdict:
            tally.runs += 1
            reference = run.session.drive(candidate)
            second = reference if defect is None else vengine.seeded(reference, defect)
            return vengine.adjudicate(reference, second, context=args.context)

        for seed in range(args.seed, args.seed + args.seeds):
            stream = vengine.generate(args.template, seed, args.count)
            verdict = verdict_for(stream)
            tally.seeds += 1
            tally.instructions += len(stream)
            tally.compared += verdict.compared
            if verdict.ok:
                if defect is not None:
                    tally.silent.append(seed)
                continue
            if defect is None:
                tally.spurious.append(seed)
                if first is None:
                    first = (seed, stream, list(stream), verdict)
                continue
            tally.reported += 1
            if first is not None:
                continue
            shortest = list(stream)
            if args.shrink:
                shortest, _spent = vengine.shrink(
                    stream, lambda candidate: not verdict_for(candidate).ok,
                    budget=args.budget)
                verdict = verdict_for(shortest)
            first = (seed, stream, shortest, verdict)
    finally:
        run.close()

    print(f"template         {args.template} ({vengine.TEMPLATES[args.template].what})")
    print(f"seeds            {args.seed} through {args.seed + args.seeds - 1}")
    print(f"second executor  {args.defect}"
          f"{'' if defect is None else ': ' + defect.what}")
    print(f"wire format      v{wire}")
    print(f"instructions     {tally.instructions} driven over {tally.seeds} streams")
    print(f"records          {tally.compared} compared")
    print(f"executor runs    {tally.runs}")

    if first is not None:
        seed, stream, shortest, verdict = first
        print(f"counterexample   seed {seed}, {len(shortest)} instructions"
              f"{f' shrunk from {len(stream)}' if args.shrink and defect else ''}")
        for at, word in enumerate(shortest):
            print(f"  [{at}] {word:08X}")
        _report_divergence(verdict)

    if defect is None:
        if not tally.spurious:
            print(f"TOTAL agree over {tally.compared} records of "
                  f"{tally.instructions} instructions, no defect seeded")
            return 0
        print(f"FAIL the reference disagreed with itself on "
              f"{len(tally.spurious)} seed(s), which is a rig defect")
        return 1

    if not tally.reported:
        print(f"FAIL the seeded defect `{defect.name}` went unreported over "
              f"{tally.compared} records: no stream carried a witness, which needs "
              f"{defect.witness}")
        return 1
    print(f"TOTAL the seeded defect `{defect.name}` is reported on "
          f"{tally.reported} of {tally.seeds} seeds, silent on "
          f"{len(tally.silent)} that carried no witness")
    return 0


def cmd_bridge(args: argparse.Namespace) -> int:
    """Drive one run with both RVFI-DII and `--trace-commit` enabled and compare them."""
    e = env.load()
    if (missing := _requirements(e)) is not None:
        print(missing, file=sys.stderr)
        return 1

    stream = vengine.generate(args.template, args.seed, args.count)
    run = _Run(e, trace_commit=True)
    try:
        wire = run.session.negotiate()
        packets = run.session.drive(stream)
    finally:
        run.close()

    commit = trace.normalize_commit(run.commit())
    view, elided = rvfi.packet_view(commit)
    digits = rvfi.address_digits(view)
    projected = vengine.project(packets, addr_digits=digits)
    verdict = trace.adjudicate_complete(view, projected, args.context)

    print(f"template         {args.template}")
    print(f"stream           {len(stream)} instructions")
    print(f"wire format      v{wire}")
    print(f"packets          {len(packets)}")
    print(f"commit records   {len(commit)}")
    print(f"comparable       {len(view)} after removing {elided.total}")
    print(f"elided           {elided.line()}")
    print(f"address width    {digits} hexadecimal digits")
    print(f"verdict          {verdict.line()}")
    print(f"trace            {run.trace_path}")

    if not verdict.ok:
        _report_divergence(verdict)
        print("FAIL the packet and the record disagree about the same run, so one of "
              "the two emitters is wrong about a field both carry")
        return 1
    print(f"TOTAL the packet stream and the commit trace agree over "
          f"{verdict.compared} records of one run")
    return 0


def cmd_adapt(args: argparse.Namespace) -> int:
    """Compare an RTL trace frame file against a golden commit trace file."""
    try:
        result = rtltrace.compare_frame_file(args.reference, args.frame, context=args.context)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read an input: {exc}", file=sys.stderr)
        return 1
    except rtltrace.FrameError as exc:
        print(f"FAIL protocol: {args.frame}: {exc}")
        print("  a frame that breaks its protocol is not adjudicated, so this is no "
              "statement about either executor's behaviour")
        return 1

    header = rtltrace.HEADER if result.hart is None else f"{rtltrace.HEADER_V2} {result.hart:016X}"
    print(f"frame            {args.frame} ({header})")
    print(f"retirements      {result.retired}")
    if result.hart is None:
        print(f"reference        {result.reference} comparable records after removing "
              f"{result.elided.total}")
        print(f"elided           {result.elided.line()}")
    else:
        print(f"reference        {result.reference} complete commit records")
    print(f"candidate        {result.candidate} records")
    print(f"verdict          {result.line()}")

    if not result.verdict.ok:
        _report_divergence(result.verdict)
        if result.verdict.divergence is not None:
            print("FAIL the RTL and the golden model disagree about the same program")
        else:
            print(f"FAIL {result.verdict.line()}")
        return 1
    if not result.complete:
        print("FAIL the two streams agree over a prefix and one of them does not end "
              "there, so the run is not a corpus-green comparison")
        return 1
    print(f"TOTAL the RTL frame and the golden commit trace agree over "
          f"{result.verdict.compared} records, both streams whole")
    return 0


@dataclass
class _Carry:
    """Accumulated corpus and seed-mutation counts for `carry`.

    `refused` tracks retirements outside the frame format's scope; `broken` tracks
    carriable members whose round-trip frame failed to compare complete; `killed`,
    `by_refusal`, `stillborn`, and `survived` tally seeded field mutations.
    """

    members: int = 0
    retirements: int = 0
    records: int = 0
    elided: rvfi.Elided = field(default_factory=rvfi.Elided)
    whole_retirements: int = 0
    whole_records: int = 0
    whole_elided: rvfi.Elided = field(default_factory=rvfi.Elided)
    words: dict[str, set[int]] = field(default_factory=dict)
    families: dict[str, list[str]] = field(default_factory=dict)
    whole: list[str] = field(default_factory=list)
    refused: dict[str, dict[str, int]] = field(default_factory=dict)
    broken: list[str] = field(default_factory=list)
    golden: list[str] = field(default_factory=list)
    killed: dict[str, int] = field(default_factory=dict)
    by_refusal: dict[str, int] = field(default_factory=dict)
    stillborn: dict[str, int] = field(default_factory=dict)
    survived: dict[str, list[str]] = field(default_factory=dict)
    silent: dict[str, int] = field(default_factory=dict)


def _golden_trace(e: env.Environment, elf: Path, trace_path: Path,
                  timeout: int) -> tuple[list[str] | None, str]:
    """Run one corpus ELF on the golden emulator and return its commit trace lines."""
    try:
        done = subprocess.run([str(e.simulator), "--config", str(e.profile),
                               "--trace-commit", "--trace-output", str(trace_path),
                               "--inst-limit", "1000000", str(elf)],
                              capture_output=True, text=True, errors="replace",
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return None, "no HTIF write within the timeout"
    try:
        lines = trace_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return None, f"no commit trace: {exc}"
    said = done.stdout + done.stderr + "\n".join(lines)
    if "SUCCESS" not in said:
        return None, f"rc={done.returncode}, no HTIF success"
    return lines, ""


def _recorded_golden(e: env.Environment, corpus: differential.Corpus,
                     member: differential.Member, work: Path,
                     timeout: int) -> tuple[list[str] | None, str]:
    """Run `member` on the golden emulator and verify its commit trace matches `member.digest`."""
    elf = differential.assemble(corpus, member, work)
    lines, why = _golden_trace(e, elf, work / f"{member.name}.trace", timeout)
    if lines is None:
        return None, why
    identity = trace.commit_digest(lines)
    digest = identity.short_digest()
    if digest != member.digest:
        return None, (f"digest {digest} over {identity.records} records against the "
                      f"manifest's {member.digest}")
    return lines, ""


def family_rows() -> list[tuple[int, int, str]]:
    rows = []
    for row in dialect.TABLE.values():
        site = row.site.split(":")[0]
        name = (site.split("/extensions/")[1].split("/")[0] if "/extensions/" in site
                else site.rsplit("/", 1)[-1])
        rows.append((row.mask, row.word, name))
    return rows


def family(insn: int, rows: list[tuple[int, int, str]]) -> str:
    """Return the `+`-joined model directory families whose `encdec` mask matches `insn`."""
    found = sorted({name for mask, word, name in rows if insn & mask == word})
    return "+".join(found) if found else "unmatched"


def _spread(positions: list[int], count: int) -> list[int]:
    """Return up to `count` evenly spaced positions from `positions`, including both ends."""
    if len(positions) <= count:
        return positions
    if count == 1:
        return positions[:1]
    step = (len(positions) - 1) / (count - 1)
    return sorted({positions[round(i * step)] for i in range(count)})


def _seed_member(name: str, golden: list[str], retires: list[rtltrace.Retire],
                 elided: rvfi.Elided, sites: int, tally: _Carry) -> None:
    for seed in rtltrace.SEEDS:
        witnesses = [at for at, retire in enumerate(retires)
                     if rtltrace.seed_replacement(retire, seed.name) is not None]
        if not witnesses:
            tally.silent[seed.name] = tally.silent.get(seed.name, 0) + 1
            continue
        for at in _spread(witnesses, sites):
            seeded = rtltrace.seed(retires, at, seed.name)
            if seeded is None:
                continue
            try:
                decoded = rtltrace.decode(rtltrace.encode(seeded))
            except rtltrace.FrameError as exc:
                if exc.kind == rtltrace.CONTINUITY:
                    tally.killed[seed.name] = tally.killed.get(seed.name, 0) + 1
                    tally.by_refusal[seed.name] = tally.by_refusal.get(seed.name, 0) + 1
                else:
                    tally.stillborn[seed.name] = tally.stillborn.get(seed.name, 0) + 1
                continue
            if rtltrace.compare_decoded(golden, decoded, elided).complete:
                tally.survived.setdefault(seed.name, []).append(f"{name}@{at}")
            else:
                tally.killed[seed.name] = tally.killed.get(seed.name, 0) + 1


def _plus(a: rvfi.Elided, b: rvfi.Elided) -> rvfi.Elided:
    return rvfi.Elided(a.scr + b.scr, a.csr + b.csr, a.traps + b.traps,
                       a.extra_reads + b.extra_reads, a.extra_writes + b.extra_writes)


def _carry_member(name: str, lines: list[str], tally: _Carry,
                  rows: list[tuple[int, int, str]], seen: dict[int, str],
                  sites: int) -> None:
    """Encode, decode, compare, and seed-test one member's digest-verified golden trace."""
    golden, elided = rtltrace.view(lines)
    retires, refusals = rtltrace.carry(golden)
    decoded = rtltrace.decode(rtltrace.encode(retires))
    result = rtltrace.compare_decoded(golden, decoded, elided)
    for insn in {r.packet.insn for r in retires}:
        if insn not in seen:
            seen[insn] = family(insn, rows)
    for fam in sorted({seen[r.packet.insn] for r in retires}):
        tally.families.setdefault(fam, []).append(name)
    tally.retirements += len(retires)
    tally.records += len(golden)
    tally.elided = _plus(tally.elided, elided)
    reasons: dict[str, int] = {}
    for refusal in refusals:
        reasons[refusal.reason] = reasons.get(refusal.reason, 0) + 1
        tally.words.setdefault(refusal.reason, set()).add(refusal.insn)
    head = (f"{name}: {len(retires)} retirements, {len(golden)} records "
            f"after eliding {elided.total}")
    if refusals:
        tally.refused[name] = reasons
        first = refusals[0]
        print(f"REFUSED {head}; {len(refusals)} retirement(s) no frame line holds "
              f"({', '.join(f'{k} {v}' for k, v in sorted(reasons.items()))}), "
              f"first at retirement {first.at}, pc {first.pc:#x}, insn "
              f"{first.insn:08X}; verdict {result.line()}")
        return
    if not result.complete:
        tally.broken.append(name)
        print(f"BROKEN  {head}; verdict {result.line()}")
        _report_divergence(result.verdict)
        return
    tally.whole.append(name)
    tally.whole_retirements += len(retires)
    tally.whole_records += len(golden)
    tally.whole_elided = _plus(tally.whole_elided, elided)
    print(f"WHOLE   {head}; {result.line()}")
    _seed_member(name, golden, decoded, elided, sites, tally)


_V2_EFFECT_FIELDS = {
    "X": ("register", "tag", "value"), "S": ("register", "tag", "value"),
    "C": ("csr", "value"),
    "R": ("address", "width", "tag", "value"), "W": ("address", "width", "tag", "value"),
    "T": ("interrupt", "cause"),
}


def _change_v2_effect(row: bytes, field: str, position: int) -> bytes:
    parts = row.decode("ascii").removesuffix("\n").split(" ")
    original = parts[position]
    if field == "width":
        parts[position] = str(int(original) + 1)
        parts[7] += "00"
    elif field in ("register", "tag", "interrupt", "cause"):
        parts[position] = str(int(original) ^ 1)
    else:
        parts[position] = original[:-1] + ("1" if original.endswith("0") else "0")
    return (" ".join(parts) + "\n").encode("ascii")


def _seed_v2_member(name: str, golden: list[str], rows: list[bytes], sites: int, tally: _Carry) -> None:
    witnesses: dict[tuple[str, str, int], list[int]] = {}
    for index, row in enumerate(rows):
        if not row.startswith(b"D "):
            continue
        parts = row.decode("ascii").split(" ", 7)
        kind = parts[3]
        for position, effect_field in enumerate(_V2_EFFECT_FIELDS[kind], start=4):
            if kind in ("R", "W") and ((effect_field == "width" and parts[6] == "1")
                                       or (effect_field == "tag" and parts[5] != "8")):
                continue
            witnesses.setdefault((kind, effect_field, position), []).append(index)
    for (kind, effect_field, position), indices in witnesses.items():
        seed_name = f"{kind}.{effect_field}"
        for index in _spread(indices, sites):
            original = rows[index]
            rows[index] = _change_v2_effect(original, effect_field, position)
            try:
                result = rtltrace.compare_normalized_v2(golden, rows)
            except rtltrace.FrameError as exc:
                tally.stillborn[seed_name] = tally.stillborn.get(seed_name, 0) + 1
                print(f"STILLBORN v2 {seed_name} {name}@{index + 1}: {exc}")
            else:
                if result.complete:
                    tally.survived.setdefault(seed_name, []).append(f"{name}@{index + 1}")
                else:
                    tally.killed[seed_name] = tally.killed.get(seed_name, 0) + 1
            finally:
                rows[index] = original


def _carry_v2_member(name: str, lines: list[str], tally: _Carry, sites: int) -> None:
    try:
        golden = trace.normalize_commit(lines)
        rows = rtltrace.carry_normalized_v2(golden).splitlines(keepends=True)
        result = rtltrace.compare_normalized_v2(golden, rows)
    except ValueError as exc:
        tally.broken.append(name)
        print(f"BROKEN v2 {name}: {exc}")
        return
    if not result.complete:
        tally.broken.append(name)
        print(f"BROKEN v2 {name}: {result.line()}")
        _report_divergence(result.verdict)
        return
    tally.whole.append(name)
    tally.whole_retirements += result.retired
    tally.whole_records += result.reference
    print(f"WHOLE v2 {name}: {result.retired} retirements, {result.line()}")
    _seed_v2_member(name, golden, rows, sites, tally)


def _report_carry_v2(tally: _Carry) -> int:
    killed = sum(tally.killed.values())
    stillborn = sum(tally.stillborn.values())
    survived = sum(len(sites) for sites in tally.survived.values())
    for kind, fields in _V2_EFFECT_FIELDS.items():
        for effect_field in fields:
            seed_name = f"{kind}.{effect_field}"
            survivors = tally.survived.get(seed_name, [])
            print(f"seed v2 {seed_name:<12} killed {tally.killed.get(seed_name, 0)}, "
                  f"stillborn {tally.stillborn.get(seed_name, 0)}, survived {len(survivors)}"
                  f"{': ' + ', '.join(survivors[:5]) if survivors else ''}")
    failed = tally.golden or tally.broken or stillborn or survived or not tally.whole
    print(f"{'FAIL' if failed else 'TOTAL'} v2 {len(tally.whole)} of {tally.members} members carried whole, "
          f"{tally.whole_records} records over {tally.whole_retirements} retirements, "
          f"{killed} killed, {stillborn} stillborn, {survived} survived, "
          f"{len(tally.golden)} missing golden runs")
    return int(bool(failed))


def cmd_carry(args: argparse.Namespace) -> int:
    """Re-encode corpus golden traces as RTL frames and verify round-trip and seeded-mutation kills."""
    if args.sites < 1:
        print("--sites must be positive", file=sys.stderr)
        return 2
    e = env.load()
    if (missing := _requirements(e)) is not None:
        print(missing, file=sys.stderr)
        return 1
    corpus = differential.load(e.root)
    wanted = set(args.member)
    members = [m for m in corpus.members if not wanted or m.name in wanted]
    if unknown := wanted - {m.name for m in members}:
        print(f"no such member: {', '.join(sorted(unknown))}", file=sys.stderr)
        return 1

    out_dir = e.lane_root / "testrig-carry"
    out_dir.mkdir(parents=True, exist_ok=True)
    lock = env.hold_lock(out_dir / "carry.log", "a frame-carrying run")
    tally = _Carry()
    rows = family_rows() if args.frame_version == 1 else []
    seen: dict[int, str] = {}
    try:
        for member in members:
            tally.members += 1
            lines, why = _recorded_golden(e, corpus, member, out_dir, args.timeout)
            if lines is None:
                tally.golden.append(f"{member.name} ({why})")
                print(f"GOLDEN  {member.name}: {why}")
                continue
            if args.frame_version == 2:
                _carry_v2_member(member.name, lines, tally, args.sites)
            else:
                _carry_member(member.name, lines, tally, rows, seen, args.sites)
    finally:
        lock.close()

    if args.frame_version == 2:
        return _report_carry_v2(tally)
    ran = tally.members - len(tally.golden)
    print(f"members          {tally.members}, {len(tally.whole)} carried whole, "
          f"{len(tally.refused)} refused, {len(tally.broken)} broken, "
          f"{len(tally.golden)} without a recorded golden run")
    print(f"records          {tally.records} in the frame's view over {tally.retirements} "
          f"retirements of all {ran} member(s) with a recorded golden run")
    print(f"elided           over those {ran}: {tally.elided.line()}")
    print(f"whole            {tally.whole_records} records over {tally.whole_retirements} "
          f"retirements in the {len(tally.whole)} member(s) carried whole")
    print(f"elided whole     over those {len(tally.whole)}: {tally.whole_elided.line()}")
    for reason, what in rtltrace.REASONS.items():
        count = sum(r.get(reason, 0) for r in tally.refused.values())
        if count:
            words = ", ".join(f"{w:08X}" for w in sorted(tally.words.get(reason, set())))
            print(f"refused          {reason}: {count} ({what}); words {words}")
    for name, holders in sorted(tally.families.items()):
        who = "" if len(holders) == ran else f": {', '.join(holders)}"
        print(f"family {name:<11} retired by {len(holders)} member(s){who}")
    for seed in rtltrace.SEEDS:
        killed = tally.killed.get(seed.name, 0)
        stillborn = tally.stillborn.get(seed.name, 0)
        survived = tally.survived.get(seed.name, [])
        refusals = tally.by_refusal.get(seed.name, 0)
        print(f"seed {seed.name:<12} killed {killed} ({refusals} by the continuity "
              f"refusal), stillborn {stillborn}, survived "
              f"{len(survived)}, no witness in {tally.silent.get(seed.name, 0)} member(s)"
              f"{': ' + ', '.join(survived[:5]) if survived else ''}")

    total_killed = sum(tally.killed.values())
    total_survived = sum(len(v) for v in tally.survived.values())
    total_stillborn = sum(tally.stillborn.values())
    if tally.golden or tally.broken or total_survived or total_stillborn or not tally.whole:
        print(f"FAIL {len(tally.golden)} golden run(s) missing, {len(tally.broken)} "
              f"carriable member(s) not whole, {total_survived} seed(s) survived, "
              f"{total_stillborn} stillborn, {len(tally.whole)} member(s) carried whole")
        return 1
    print(f"TOTAL {len(tally.whole)} of {tally.members} member(s) carried whole and "
          f"{total_killed} seeded field change(s) reported; {len(tally.refused)} member(s) "
          f"hold retirements no frame line can carry, which is the port's gap and not "
          f"the core's behaviour")
    return 0


def cmd_bmc(args: argparse.Namespace) -> int:
    """Print the bounded model-checking smoke plan (`[vos/bmc.py](../bmc.py)`) and validate its scope."""
    if args.udb_wheel is not None:
        from vos import bmc_udb

        try:
            checked = bmc_udb.check_wheel(args.udb_wheel)
        except (KeyError, OSError, TypeError, ValueError) as exc:
            print(f"FAIL UDB encodings: {exc}")
            return 1
        print(f"ok UDB encodings: {checked} standard RV64 forms match the Sail dialect")
    _rule("the predicate (R-15-094: bounded-depth evidence, the ground of no refinement)")
    print("  for the curated scalar core under a riscv-formal wrapper, with instruction")
    print("  and data memory responses unconstrained and reset held for the first cycle,")
    print("  no check below finds a counterexample within its depth, a check that states")
    print("  an assumption being run under that assumption as well, and the cover check")
    print("  reaches a retirement of the in-scope forms within the instruction depth")

    _rule("the checks, at provisional depths the first run sets and records")
    for check in bmc.CHECKS:
        print(f"  {check.name:<9} {check.depth:>3}  {check.decides}")
        if check.assumes:
            print(f"  {'':<9} {'':>3}  assuming {check.assumes}")

    covered = bmc.scope()
    _rule(f"the instruction scope, read out of the dialect table ({len(covered)} forms)")
    ctors = sorted(bmc.SCOPE)
    for index, batch in enumerate(batched(ctors, 7, strict=False)):
        print(f"  {'constructors' if index == 0 else '':<12} {', '.join(batch)}")
    for batch in batched(covered, 10, strict=False):
        print(f"  {' '.join(batch)}")

    _rule("in scope, and judged by a model owed in place of riscv-formal's")
    for name, why in sorted(bmc.MODELS_OWED.items()):
        print(f"  {name:<10} {why}")

    _rule("excluded, and why riscv-formal's model cannot judge it here")
    for ctor, why in sorted(bmc.EXCLUDED.items()):
        print(f"  {ctor:<10} {why}")
    print("  and every constructor outside the classified files: the capability, CSR,")
    print("  atomic, vector and FEC forms, whose semantics here are not riscv-formal's")

    _rule("what it waits on")
    for name, what in bmc.INPUTS:
        print(f"  {name:<13} {what}")

    wrong = bmc.findings()
    for finding in wrong:
        print(f"FAIL {finding}")
    if wrong:
        return 1
    print("\nNOT RUN: this is the plan the smoke runs once the inputs above exist; no "
          "check has been run against any core.")
    return 0


# Stimulus word layout (`stim_t` in `[tools/rvfi-harness/vos_rvfi_frame_tb.sv](../../rvfi-harness/vos_rvfi_frame_tb.sv)`),
# MSB first.
HARNESS_DIR = "tools/rvfi-harness"
HARNESS_SOURCES = (f"{HARNESS_DIR}/vos_rvfi_frame.sv", f"{HARNESS_DIR}/vos_rvfi_frame_tb.sv")
HARNESS_V2_SOURCES = (
    f"{HARNESS_DIR}/vos_rvfi_frame_v2_pkg.sv",
    f"{HARNESS_DIR}/vos_rvfi_frame_v2.sv",
    f"{HARNESS_DIR}/vos_rvfi_frame_v2_tb.sv",
)
ASSERTION_BENCH = f"{HARNESS_DIR}/vos_assertion_policy_tb.sv"
ASSERTION_LOCK = "+verilator+assert+lock"
STIMULUS: tuple[tuple[str, int], ...] = (
    ("pad", 6), ("valid", 1), ("trap", 1), ("cause", 64), ("pc_rdata", 64),
    ("pc_wdata", 64), ("insn", 32), ("rd_addr", 5), ("rd_tag", 1), ("rd_bits", 64),
    ("mem_addr", 64), ("mem_rmask", 8), ("mem_wmask", 8), ("mem_rtag", 1),
    ("mem_wtag", 1), ("mem_rdata", 64), ("mem_wdata", 64))
STIMULUS_BITS = 512


@dataclass(frozen=True)
class Drive:
    """One stimulus line: a retirement, a stale cause the port presents, or an idle cycle."""

    retire: rtltrace.Retire | None
    stale_cause: int = 0


def stimulus_line(drive: Drive) -> str:
    """Encode `drive` as a 128-hex-digit `stim_t` word for `$readmemh`."""
    values = dict.fromkeys((name for name, _ in STIMULUS), 0)
    if drive.retire is not None:
        packet = drive.retire.packet
        read = rvfi.mask_access(packet.mem_rmask)
        write = rvfi.mask_access(packet.mem_wmask)
        values.update(
            valid=int(not packet.trap), trap=packet.trap,
            cause=drive.retire.cause if packet.trap else drive.stale_cause,
            pc_rdata=packet.pc_rdata, pc_wdata=packet.pc_wdata, insn=packet.insn,
            rd_addr=packet.rd_addr, rd_tag=int(packet.rd_tag), rd_bits=packet.rd_wdata,
            mem_addr=packet.mem_addr,
            mem_rmask=0 if read is None else (1 << read[0]) - 1,
            mem_wmask=0 if write is None else (1 << write[0]) - 1,
            mem_rtag=0 if read is None else int(read[1]),
            mem_wtag=0 if write is None else int(write[1]),
            mem_rdata=packet.mem_rdata, mem_wdata=packet.mem_wdata)
    word = 0
    for name, width in STIMULUS:
        if values[name] >> width:
            raise ValueError(f"stimulus field {name} {values[name]:#x} is wider than "
                             f"{width} bits")
        word = (word << width) | values[name]
    return f"{word:0{STIMULUS_BITS // 4}X}"


def _synthetic_drives() -> list[Drive]:
    """Return synthetic stimulus exercising every writer rule (including tagged capabilities)."""
    base = rvfi.Execution(wire=rtltrace.WIRE, integer_present=True, memory_present=True)

    def at(order: int, pc: int, insn: int, **fields: int | bool) -> rtltrace.Retire:
        cause = int(fields.pop("cause", 0))
        return rtltrace.Retire(replace(base, order=order, pc_rdata=pc, pc_wdata=pc + 4,
                                       insn=insn, **fields), cause)

    return [
        Drive(at(0, 0x80000000, 0x00100293, rd_addr=5, rd_wdata=1)),
        Drive(None),
        Drive(at(1, 0x80000004, 0xFE12825B, rd_addr=9, rd_tag=True,
                  rd_wdata=0xC879000080008040)),
        Drive(at(2, 0x80000008, 0x0094B023, mem_addr=0x80008040, mem_wmask=0x1FF,
                  mem_wdata=0xC800000000000000)),
        Drive(at(3, 0x8000000C, 0x00042303, mem_addr=0x80008040, mem_rmask=0xF,
                  mem_rdata=0xFFFFFFFFFFFF0400, rd_addr=6, rd_wdata=0xFFFFFFFFFFFF0400)),
        Drive(at(4, 0x80000010, 0x00000013), stale_cause=5),
        Drive(at(5, 0x80000014, 0x00A4A3AF, mem_addr=0x80008048, mem_rmask=0x1FF,
                  mem_wmask=0xFF, mem_rdata=0xC879000080008040, mem_wdata=7, rd_addr=31,
                  rd_tag=True, rd_wdata=0xC879000080008040)),
        Drive(at(6, 0x80000018, 0x00050003, trap=1, cause=28)),
    ]


def _framesim_one(binary: Path, work: Path, name: str,
                  drives: list[Drive]) -> tuple[list[rtltrace.Retire] | None, str]:
    """Run `drives` through the compiled `framesim` binary and decode the resulting frame."""
    stim = work / f"{name}.stim"
    frame = work / f"{name}.frame"
    stim.write_text("".join(stimulus_line(d) + "\n" for d in drives), encoding="ascii",
                    newline="\n")
    frame.unlink(missing_ok=True)
    done = subprocess.run([str(binary), ASSERTION_LOCK,
                           f"+stimulus={stim}", f"+count={len(drives)}",
                           f"+frame={frame}"], capture_output=True, text=True,
                          errors="replace", check=False, cwd=work)
    if done.returncode:
        return None, f"the bench exited {done.returncode}: {(done.stdout + done.stderr)[-300:]}"
    try:
        return rtltrace.decode(frame.read_text(encoding="utf-8", newline="")), ""
    except (OSError, rtltrace.FrameError) as exc:
        return None, f"the frame the writer wrote is refused: {exc}"


# Verilator lint classes waived under `-Wall` for the frame writer build.
VERILATOR_WAIVERS: tuple[str, ...] = ("UNUSEDPARAM", "UNUSEDSIGNAL")

# Seeded defects in `[tools/rvfi-harness/vos_rvfi_frame.sv](../../rvfi-harness/vos_rvfi_frame.sv)`
# verified by `framesim --controls`. Each anchor must occur exactly once.
WRITER_MUTANTS: dict[str, tuple[str, str]] = {
    "no-x0-rule": ("automatic logic [63:0] rd    = x0 ? 64'd0 : mem[63:0];",
                   "automatic logic [63:0] rd    = mem[63:0];"),
    "valid-only": ("if (valid_i[i] || trap_i[i]) begin", "if (valid_i[i]) begin"),
    "stale-cause": ("automatic logic [63:0] cause = trap_i[i] ? cause_i[i] : 64'd0;",
                    "automatic logic [63:0] cause = cause_i[i];"),
    "tag-dropped": ("automatic logic        rdtag = x0 ? 1'b0 : mem[CTLEN-1];",
                    "automatic logic        rdtag = 1'b0;"),
    "order-from-one": ("order  <= '0;", "order  <= 64'd1;"),
}


def _verilate_sources(verilator: str, here: Path, sources: Sequence[Path],
                      top: str) -> subprocess.CompletedProcess[str]:
    """Build an assertion-enabled bench in `here`, retaining its compiler log."""
    built = subprocess.run(
        [verilator, "--binary", "--assert", "--timescale", "1ns/1ps", "-Wall",
         *(f"-Wno-{waiver}" for waiver in VERILATOR_WAIVERS), "--Mdir", str(here / "obj_dir"),
         "-o", "framesim", "--top-module", top, *(str(s) for s in sources)],
        capture_output=True, text=True, errors="replace", check=False, cwd=here)
    (here / "build.log").write_text(built.stdout + built.stderr, encoding="utf-8")
    return built


def _verilate(verilator: str, root: Path, here: Path,
              writer: Path) -> subprocess.CompletedProcess[str]:
    """Build the frame writer bench and `writer` under Verilator in `here`."""
    sources = (root / rtl.FORMAT_PACKAGE, root / rtl.ADAPTER_PACKAGE, writer,
               root / HARNESS_SOURCES[1])
    return _verilate_sources(verilator, here, sources, "vos_rvfi_frame_tb")


def _assertion_controls(verilator: str, root: Path, work: Path) -> int:
    """Verify locked assertion evaluation, locked failure despite RTL disable, and unlocked suppression."""
    here = work / "assertion-policy"
    here.mkdir(parents=True, exist_ok=True)
    built = _verilate_sources(verilator, here, (root / ASSERTION_BENCH,),
                              "vos_assertion_policy_tb")
    if built.returncode:
        print(f"FAIL assertion-policy: STILLBORN bench; no assertion was exercised; "
              f"log {here / 'build.log'}")
        return 1
    failures = 0
    for name, locked, failing in (("locked-pass", True, False),
                                   ("locked-fail", True, True),
                                   ("unlocked-fail", False, True)):
        command = [str(here / "obj_dir" / "framesim")]
        if locked:
            command.append(ASSERTION_LOCK)
        if failing:
            command.append("+fail")
        done = subprocess.run(command, capture_output=True, text=True, errors="replace",
                              check=False, cwd=here)
        text = done.stdout + done.stderr
        (here / f"{name}.log").write_text(text, encoding="utf-8")
        disabled = "assertion-policy: disable requested" in text
        passed = "assertion-policy: assertion passed" in text
        failed = "assertion-policy: assertion failed" in text
        completed = "assertion-policy: completed" in text
        if locked and failing:
            valid = disabled and done.returncode != 0 and failed and not completed and not passed
            outcome = "assertion refused the failing value despite RTL disable"
        else:
            valid = disabled and done.returncode == 0 and completed and not failed and passed == locked
            outcome = ("assertion evaluated successfully" if locked else
                       "RTL disable suppressed the failing assertion")
        if not valid:
            failures += 1
            print(f"FAIL assertion-policy {name}: exit {done.returncode}; "
                  f"log {here / f'{name}.log'}")
        else:
            print(f"ok assertion-policy {name}: {outcome}")
    return failures


def _writer_controls(verilator: str, root: Path, work: Path, drives: list[Drive],
                     want: list[rtltrace.Retire]) -> int:
    """Build and drive each `WRITER_MUTANTS` entry against `drives`, returning the failure count."""
    source = (root / HARNESS_SOURCES[0]).read_text(encoding="utf-8")
    killed = survived = stillborn = unseeded = 0
    for name, (old, new) in WRITER_MUTANTS.items():
        if source.count(old) != 1:
            unseeded += 1
            print(f"UNSEEDED  {name}: its anchor occurs {source.count(old)} time(s) in "
                  f"the writer")
            continue
        here = work / "controls" / name
        here.mkdir(parents=True, exist_ok=True)
        mutant = here / Path(HARNESS_SOURCES[0]).name
        mutant.write_text(source.replace(old, new), encoding="utf-8", newline="\n")
        built = _verilate(verilator, root, here, mutant)
        if built.returncode:
            stillborn += 1
            last = (built.stdout + built.stderr).strip().splitlines()[-1:] or ["no output"]
            print(f"STILLBORN {name}: {last[0]}")
            continue
        got, why = _framesim_one(here / "obj_dir" / "framesim", here, "synthetic", drives)
        if got is None or got != want:
            killed += 1
            print(f"killed    {name}: {why or 'the frame came back different'}")
        else:
            survived += 1
            print(f"SURVIVED  {name}: the frame came back field for field")
    print(f"controls         {killed} killed, {survived} survived, {stillborn} stillborn, "
          f"{unseeded} unseeded of {len(WRITER_MUTANTS)} writer mutant(s)")
    return survived + stillborn + unseeded


# Independent expected effects for the typed SystemVerilog fixture.
_FRAME_V2_REFERENCE = [
    "I 0 0000000080000000 00010293",
    "X 4 0 0000000000000000",
    "X 5 1 C8000000FFFF0400",
    "R 080001000 8 1 C8000000FFFF0400",
    "W 080002000 1 0 7F",
    "R 080003000 2 0 CAFE",
    "W 080004000 64 0 AB" + "00" * 62 + "1A",
    "R F123456789ABCDEF 4 0 01234567",
    "I 1 0000000080000004 00000000",
    "S 31 1 C8000000FFFF0404",
    "C 342 000000000000001C",
    "C 343 00000000000001B3",
    "T 1 28",
    "I 2 0000000080000100 00000013",
    "S 28 1 C8000000FFFF0410",
    "I 3 0000000080000104 00000013",
]

_FRAME_V2_MUTANTS = {
    "valid-only": ("if (valid_i[port] || trap_i[port])", "if (valid_i[port])"),
    "repeat-first-effect": ("effect_text(effects_i[port][i])",
                            "effect_text(effects_i[port][0])"),
    "change-memory-address": ('address = $sformatf("%h", effect.address);',
                              'address = $sformatf("%h", effect.address ^ 64\'d1);'),
    "change-trap-cause": ("effect.value[63], effect.value[62:0]",
                          "effect.value[63], effect.value[62:0] ^ 63'd1"),
    "wrong-total-effects": ("next_retired, next_effects);",
                            "next_retired, next_effects + 64'd1);"),
}


def _run_frame_v2(work: Path, name: str, *args: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    frame = work / f"{name}.frame"
    frame.unlink(missing_ok=True)
    done = subprocess.run(
        [str(work / "obj_dir" / "framesim"), ASSERTION_LOCK, f"+frame={frame}", *args],
        capture_output=True, text=True, errors="replace", check=False, cwd=work)
    (work / f"{name}.log").write_text(done.stdout + done.stderr, encoding="utf-8")
    return done, frame


def _compare_frame_v2(frame: Path) -> str:
    """Name a wire refusal or comparison finding, with an empty result on full agreement."""
    try:
        result = rtltrace.compare_frame_file(_FRAME_V2_REFERENCE, frame)
    except rtltrace.FrameError as exc:
        return str(exc)
    if not result.complete or result.hart != 42 or result.retired != 4:
        return f"hart {result.hart}, {result.retired} retirements: {result.line()}"
    return ""


def _framesim_v2(verilator: str, root: Path, work: Path, controls: bool) -> int:
    """Qualify the typed scalar writer fixture without loading an emulator or core."""
    work.mkdir(parents=True, exist_ok=True)
    pkg, writer, bench = (root / path for path in HARNESS_V2_SOURCES)
    built = _verilate_sources(verilator, work, (pkg, writer, bench), "vos_rvfi_frame_v2_tb")
    if built.returncode:
        print(f"FAIL v2 writer build: {work / 'build.log'}")
        return 1
    done, frame = _run_frame_v2(work, "synthetic")
    why = _compare_frame_v2(frame) if done.returncode == 0 and frame.is_file() else (
        f"no completed frame: {work / 'synthetic.log'}")
    if why:
        print(f"FAIL v2 synthetic: {why}")
        return 1
    print(f"ok v2 synthetic: {len(_FRAME_V2_REFERENCE)} complete commit records")
    if not controls:
        return 0

    failures = 0
    done, frame = _run_frame_v2(work, "wrong-order", "+wrong-order")
    try:
        rtltrace.decode_v2(frame.read_bytes())
    except rtltrace.FrameError as exc:
        refused = done.returncode == 0 and exc.kind == "order"
    except OSError:
        refused = False
    else:
        refused = False
    if not refused:
        print("FAIL v2 wrong-order: the writer did not carry a detectable order error")
        failures += 1
    for name, marker in (
        ("unattached-effect", "effect without an owning retirement"),
        ("extra-effect", "retirement exceeds its effect slot count"),
        ("overwidth", "memory effect exceeds writer bounds"),
        ("short-address", "memory effect exceeds writer bounds"),
    ):
        done, _ = _run_frame_v2(work, name, f"+{name}")
        if done.returncode == 0 or marker not in done.stdout + done.stderr:
            print(f"FAIL v2 {name}: expected the writer's bounds failure; {work / f'{name}.log'}")
            failures += 1

    source = writer.read_text(encoding="utf-8")
    killed = 0
    for name, (old, new) in _FRAME_V2_MUTANTS.items():
        if source.count(old) != 1:
            print(f"UNSEEDED v2 {name}: expected one writer anchor")
            continue
        here = work / "controls" / name
        here.mkdir(parents=True, exist_ok=True)
        mutant = here / writer.name
        mutant.write_text(source.replace(old, new), encoding="utf-8", newline="\n")
        built = _verilate_sources(verilator, here, (pkg, mutant, bench), "vos_rvfi_frame_v2_tb")
        if built.returncode:
            print(f"STILLBORN v2 {name}: {here / 'build.log'}")
            continue
        done, frame = _run_frame_v2(here, "synthetic")
        if done.returncode or not frame.is_file():
            print(f"FAIL v2 {name}: no completed mutant frame; {here / 'synthetic.log'}")
            continue
        if why := _compare_frame_v2(frame):
            killed += 1
            print(f"killed v2 {name}: {why}")
        else:
            print(f"SURVIVED v2 {name}: the frame came back field for field")
    print(f"controls v2      {killed} killed of {len(_FRAME_V2_MUTANTS)} writer mutant(s)")
    return failures + len(_FRAME_V2_MUTANTS) - killed


def cmd_framesim(args: argparse.Namespace) -> int:
    """Build both Verilator frame writers and compare their decoded fixture outputs.

    Qualifies the locked assertion policy and verifies both synthetic round
    trips. `--controls` exercises the seeded writer defects, and `--corpus`
    drives the version-1 writer over the differential-corpus members it can carry.
    """
    e = env.load()
    root = e.root
    work = e.lane_root / "rvfi-harness"
    work.mkdir(parents=True, exist_ok=True)
    out: list[str] = []
    verilator = rtl._require_verilator(out)
    if verilator is None:
        print("\n".join(out))
        return 1
    lock = env.hold_lock(work / "framesim.log", "a frame-writer simulation")
    try:
        policy_failures = _assertion_controls(verilator, root, work)
        v2_failures = _framesim_v2(verilator, root, work / "v2", args.controls)
        built = _verilate(verilator, root, work, root / HARNESS_SOURCES[0])
        if built.returncode:
            print(built.stdout + built.stderr)
            print(f"FAIL the frame writer does not build under Verilator; log "
                  f"{work / 'build.log'}")
            return 1
        warnings = sum(1 for line in (built.stdout + built.stderr).splitlines()
                       if line.startswith("%Warning"))
        binary = work / "obj_dir" / "framesim"

        drives = _synthetic_drives()
        want = [d.retire for d in drives if d.retire is not None]
        got, why = _framesim_one(binary, work, "synthetic", drives)
        if got is None or got != want:
            print(f"FAIL synthetic: {why or 'the frame came back different'}")
            for line in (f"  want {w}\n  got  {g}" for w, g in zip(want, got or [], strict=False)
                         if w != g):
                print(line)
            return 1
        print(f"ok synthetic: {len(got)} retirement(s) from {len(drives)} stimulus "
              f"line(s) came back field for field")

        uncontrolled = (_writer_controls(verilator, root, work, drives, want)
                        if args.controls else 0)
        failures = 0
        members = 0
        retired = 0
        if args.corpus:
            corpus = differential.load(root)
            for member in corpus.members:
                lines, why = _recorded_golden(e, corpus, member, work, args.timeout)
                if lines is None:
                    print(f"FAIL {member.name}: {why}")
                    failures += 1
                    continue
                golden, elided = rtltrace.view(lines)
                retires, refusals = rtltrace.carry(golden)
                if refusals:
                    print(f"skip {member.name}: {len(refusals)} retirement(s) no frame "
                          f"line holds")
                    continue
                got, why = _framesim_one(binary, work, member.name,
                                         [Drive(r) for r in retires])
                if got is None or got != retires:
                    first = next((i for i, (w, g) in enumerate(
                        zip(retires, got or [], strict=False)) if w != g), None)
                    print(f"FAIL {member.name}: {why or f'retirement {first} came back different'}")
                    if first is not None and got is not None:
                        print(f"  want {retires[first]}\n  got  {got[first]}")
                    failures += 1
                    continue
                result = rtltrace.compare_decoded(golden, got, elided)
                if not result.complete:
                    print(f"FAIL {member.name}: {result.line()}")
                    failures += 1
                    continue
                members += 1
                retired += len(retires)
                print(f"ok {member.name}: {len(retires)} retirement(s) through the writer, "
                      f"{result.line()}")
    finally:
        lock.close()

    print(f"verilator        {rtl.VERILATOR_PIN}, {warnings} warning line(s) under -Wall "
          f"with {' and '.join(VERILATOR_WAIVERS)} waived")
    if failures or uncontrolled or policy_failures or v2_failures:
        if policy_failures:
            print(f"FAIL {policy_failures} assertion-policy control(s) did not decide "
                  "as required")
        if failures:
            print(f"FAIL {failures} member(s) did not come back whole through the writer")
        if uncontrolled:
            print(f"FAIL {uncontrolled} writer mutant(s) survived, were stillborn or "
                  f"found no anchor, so the synthetic check is not shown to see them")
        return 1
    controls_part = (f", every one of {len(WRITER_MUTANTS)} writer mutants is reported"
                     if args.controls else "")
    corpus_part = (f" and {members} corpus member(s) over {retired} retirements agree "
                   f"whole" if args.corpus else "")
    print(f"TOTAL the writer's frames decode as stated{controls_part}{corpus_part}; the "
          f"driver is a fixture, so nothing here is about the core")
    return 0


def cmd_gpr_probe(args: argparse.Namespace) -> int:
    """Bind a probe to the imported flip-flop register file and compare its framed effects."""
    e = env.load()
    work = e.lane_root / "rvfi-gpr-probe"
    work.mkdir(parents=True, exist_ok=True)
    diagnostics: list[str] = []
    verilator = rtl._require_verilator(diagnostics)
    if verilator is None:
        print("\n".join(diagnostics))
        return 1
    core = e.root / rtl_width.CORE
    config = work / "config_pkg.sv"
    harness = e.root / HARNESS_DIR
    probe = harness / "vos_rvfi_gpr_probe.sv"
    expected = [
        "I 0 0000000080000000 00000013", "X 7 1 C8000000FFFF0400",
        "I 1 0000000080000004 00000013", "X 7 1 C8000000FFFF0400",
        "I 2 0000000080000008 00000013", "I 3 000000008000000C 00000013",
        "I 4 0000000080000010 00000013", "X 7 0 C8000000FFFF0400",
        "I 5 0000000080000014 00000013", "X 31 0 FEDCBA9876543210",
    ]
    lock = env.hold_lock(work / "probe.log", "a bound scalar GPR probe simulation")
    try:
        if not (core / ".git").exists():
            print(f"FAIL populate the pinned scalar core at {core}")
            return 1
        pin, _, rows = rtl_width.load(e.root)
        original = tuple(str(core / row.path) for row in rows)
        staged = rtl_width.stage(e.root, original, work)
        config.write_bytes(subprocess.run(
            ["git", "-C", str(core), "show", f"{pin}:core/include/config_pkg.sv"],
            capture_output=True, check=True).stdout)
        files = {row.path: Path(path) for row, path in zip(rows, staged.lines, strict=True)}
        sources = (harness / "gpr_probe.vlt", config, e.root / rtl.FORMAT_PACKAGE,
                   e.root / rtl.ADAPTER_PACKAGE, e.root / "rtl/vos_c_class_config_pkg.sv",
                   files["core/include/build_config_pkg.sv"], files["core/ariane_regfile_ff.sv"],
                   *(e.root / name for name in HARNESS_V2_SOURCES[:2]))
        candidates: dict[str, tuple[Path, tuple[str, str] | None]] = {"baseline": (probe, None)}
        if args.controls:
            source = probe.read_text(encoding="utf-8")
            for name, old, new, divergence in (
                ("truncated", "cap_reg_t'(wdata_i[p])", "cap_reg_t'(64'(wdata_i[p]))",
                 ("X 7 1 C8000000FFFF0400", "X 7 0 08000000FFFF0400")),
                ("write-disabled", "&& we_i[p] ", " ",
                 ("I 000000008000000C 00000013", "X 7 0 37FFFFFF0000FBFF")),
            ):
                if source.count(old) != 1:
                    print(f"UNSEEDED {name}: missing unique GPR probe anchor")
                    return 1
                destination = work / name / probe.name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(source.replace(old, new), encoding="utf-8", newline="\n")
                candidates[name] = (destination, divergence)
        for name, (candidate, divergence) in candidates.items():
            here = work / name
            here.mkdir(parents=True, exist_ok=True)
            built = _verilate_sources(verilator, here, (*sources, candidate,
                                      harness / "vos_rvfi_gpr_probe_tb.sv"), "vos_rvfi_gpr_probe_tb")
            if built.returncode:
                print(f"{'FAIL' if name == 'baseline' else 'STILLBORN'} {name}: {here / 'build.log'}")
                return 1
            done, frame = _run_frame_v2(here, "register-writes")
            if done.returncode or not frame.is_file():
                print(f"FAIL {name}: {here / 'register-writes.log'}")
                return 1
            result = rtltrace.compare_frame_file(expected, frame)
            if (result.hart != 0 or result.retired != 6 or result.complete != (divergence is None)
                    or result.verdict.divergence != divergence):
                print(f"FAIL {name}: {result.line()}")
                return 1
            print(f"{'ok' if name == 'baseline' else 'killed'} {name}: {result.line()}")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"FAIL GPR probe: {exc}")
        return 1
    finally:
        lock.close()
    return 0


def cmd_bmc_frontend(args: argparse.Namespace) -> int:
    """Run the [Yosys fixture](../../rvfi-harness/bmc_frontend.ys) with a reviewed executable."""
    root = env.load(toolchain=False).root
    try:
        executable = args.yosys.resolve(strict=True)
        if receipts.digest(executable) != "45322d262c7881ecc0d7d5b9fb3a8cf0ad122f153740577265f1734f49330aae":
            print("FAIL formal front end: expected the reviewed Linux ARM64 libexec/yosys binary")
            return 1
        done = subprocess.run([str(executable), "-Q", "-T", "-s", "bmc_frontend.ys"],
                              cwd=root / HARNESS_DIR, capture_output=True, text=True,
                              timeout=60, check=False)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"FAIL formal front end: {exc}")
        return 1
    if done.returncode or "FreeHold formal controls passed" not in done.stdout.splitlines():
        print(done.stdout, done.stderr, sep="\n")
        print("FAIL formal front end: missing or failed property checks")
        return 1
    print("ok formal front end: cover reachable, assertion holds, corruption and missing assumption detected")
    return 0


def cmd_bmc_models(_args: argparse.Namespace) -> int:
    """Compare a simulated RVFI checker with the lane's concrete Sail execution."""
    lane = env.load()
    work = lane.lane_root / "rvfi-harness" / "bmc-models"
    work.mkdir(parents=True, exist_ok=True)
    sources = tuple(f"{HARNESS_DIR}/vos_bmc_{name}.sv"
                    for name in ("m_results", "bit_results", "rvfi", "rvfi_tb"))
    owners = (*sources, dialectgen.TABLE, "tools/vos/bmc.py", "tools/vos/bmc_vectors.py",
              "tools/vos/dialect.py", "tools/vos/image.py", "tools/vos/cli/rtl.py",
              "tools/vos/cli/testrig.py", "tools/vos/asm.py", "tools/vos/trace.py", "tools/vos/cli/model.py")

    def inputs() -> dict[str, str]:
        return {**receipts.file_digests(lane.root, owners), "profile": receipts.digest(lane.profile),
                "simulator": receipts.digest(lane.simulator)}

    try:
        with env.hold_lock(work / "models", "an RVFI replacement model simulation"):
            before = inputs()
            pairs = list(bmc_vectors.operands())
            elf, vectors = work / "models.elf", work / "vectors.txt"
            case, rows = bmc_vectors.execute(lane, elf, pairs)
            vectors.write_text("".join(rows), encoding="ascii")
            vector_hash = receipts.digest(vectors)
            if _verilate_models(lane.root, work, sources, vectors, len(rows)):
                return 1
            if before != inputs() or receipts.digest(vectors) != vector_hash:
                print("FAIL replacement models: inputs changed during model comparison")
                return 1
            receipt = work / "report.json"
            receipts.write(receipt, {
                "schema": "vos.rvfi-models/1", "inputs": before, "verilator": rtl.VERILATOR_PIN,
                "elf_sha256": receipts.digest_bytes(case.elf),
                "trace_sha256": trace.CommitDigest(case.golden).hexdigest(), "vectors_sha256": vector_hash,
                "pairs": len(pairs), "models": bmc_vectors.instructions(), "vectors": len(rows),
            })
            print(f"ok simulated retirement checks against Sail ({receipt}). Formal smoke remains open.")
    except (OSError, ValueError, dialect.AsmError, subprocess.SubprocessError) as exc:
        print(f"FAIL replacement models: {exc}")
        return 1
    return 0


def _verilate_models(root: Path, work: Path, sources: Sequence[str], vectors: Path, count: int) -> int:
    diagnostics: list[str] = []
    verilator = rtl._require_verilator(diagnostics)
    if verilator is None:
        print("\n".join(diagnostics))
        return 1
    built = _verilate_sources(verilator, work, [root / path for path in sources], "vos_bmc_rvfi_tb")
    if built.returncode:
        print(f"FAIL replacement models build: {work / 'build.log'}")
        return 1
    models = len(bmc.MODELS_OWED)
    done = subprocess.run([str(work / "obj_dir" / "framesim"), ASSERTION_LOCK,
                           f"+vectors={vectors}", f"+count={count}", f"+models={models}"],
                          capture_output=True, text=True, check=False, cwd=work, timeout=60)
    (work / "check.log").write_text(done.stdout + done.stderr, encoding="utf-8")
    if done.returncode or f"ok {models} models, {count} vectors" not in done.stdout.splitlines():
        print(f"FAIL replacement models simulation: {work / 'check.log'}")
        return 1
    print(done.stdout.strip())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py testrig", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("protocol", suggest_on_error=True, help="the wire this rig speaks, and where the two "
                   "formats meet").set_defaults(run=cmd_protocol)

    sub.add_parser("handshake", suggest_on_error=True, help="negotiate with the emulator and report it"
                   ).set_defaults(run=cmd_handshake)

    def stream_args(target: argparse.ArgumentParser) -> None:
        target.add_argument("--template", default="mixed", choices=sorted(vengine.TEMPLATES),
                            help="what kind of stream to generate")
        target.add_argument("--seed", type=int, default=1, help="the generator's seed")
        target.add_argument("--count", type=int, default=200,
                            help="instructions after the template's preamble")
        target.add_argument("--context", metavar="RECORDS", type=int, default=4,
                            help="records of agreement to print before a divergence")

    run = sub.add_parser("run", suggest_on_error=True, help="generate, drive, adjudicate, and shrink")
    stream_args(run)
    run.add_argument("--defect", default="w-form-no-sext",
                     help=f"the defect the second executor carries, or {NO_DEFECT}")
    run.add_argument("--seeds", type=int, default=1,
                     help="how many consecutive seeds to sweep")
    run.add_argument("--shrink", action="store_true",
                     help="reduce the counterexample by delta debugging")
    run.add_argument("--budget", metavar="RUNS", type=int, default=4000,
                     help="the most executor runs the shrinker may spend")
    run.set_defaults(run=cmd_run)

    bridge = sub.add_parser("bridge", suggest_on_error=True,
                            help="hold the packets against the commit records of one run")
    stream_args(bridge)
    bridge.set_defaults(run=cmd_bridge)

    adapt = sub.add_parser("adapt", suggest_on_error=True, help="hold an RTL frame against the golden commit "
                           "trace of the same program")
    adapt.add_argument("frame", type=Path, help=f"the RTL harness's `{rtltrace.FORMAT}` frame")
    adapt.add_argument("reference", type=Path,
                       help="the emulator's commit trace of the same program")
    adapt.add_argument("--context", metavar="RECORDS", type=int, default=4,
                       help="records of agreement to print before a divergence")
    adapt.set_defaults(run=cmd_adapt)

    carry = sub.add_parser("carry", suggest_on_error=True, help="re-encode the corpus's golden traces as frames "
                           "and hold the adapter to them and to seeded changes")
    carry.add_argument("member", nargs="*", help="corpus members to run (default: all)")
    carry.add_argument("--frame-version", type=int, choices=(1, 2), default=1,
                       help="frame format to qualify (default: 1)")
    carry.add_argument("--sites", type=int, default=4,
                       help="maximum sites per seed and member")
    carry.add_argument("--timeout", metavar="SECONDS", type=int, default=120,
                       help="seconds one member may run on the emulator")
    carry.set_defaults(run=cmd_carry)

    framesim = sub.add_parser("framesim", suggest_on_error=True, help="build the SystemVerilog frame writer and "
                              "hold what it writes to the decoder")
    framesim.add_argument("--controls", action="store_true",
                          help="also build each seeded writer mutant and require the "
                               "synthetic stimulus to report it")
    framesim.add_argument("--corpus", action="store_true",
                          help="also drive every member carry holds whole, from its "
                               "golden trace")
    framesim.add_argument("--timeout", metavar="SECONDS", type=int, default=120,
                          help="seconds one member may run on the emulator")
    framesim.set_defaults(run=cmd_framesim)

    gpr = sub.add_parser("gpr-probe", help="compare staged scalar register-file write observations")
    gpr.add_argument("--controls", action="store_true", help="compile and detect faulty probes")
    gpr.set_defaults(run=cmd_gpr_probe)

    sub.add_parser("bmc-models", help="simulate replacement RVFI checks with Sail vectors"
                   ).set_defaults(run=cmd_bmc_models)
    frontend = sub.add_parser("bmc-frontend", help="trial integrated read_slang on a standalone fixture")
    frontend.add_argument("--yosys", type=Path, required=True, help="guest path to the reviewed libexec/yosys")
    frontend.set_defaults(run=cmd_bmc_frontend)
    plan = sub.add_parser("bmc", suggest_on_error=True, help="print the bounded model-checking smoke plan")
    plan.add_argument("--udb-wheel", type=Path, help="also compare RV64 encoding fields with a local UDB wheel")
    plan.set_defaults(run=cmd_bmc)

    args = parser.parse_args(argv)
    handler = cast("TestRigHandler", args.run)
    return handler(args)

