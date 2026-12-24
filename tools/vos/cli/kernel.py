#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M4.4 kernel instance host differential, trace reader, and target controls.

    python tools/run.py kernel vectors [--show N]
    python tools/run.py kernel check [--vectors FILE]
    python tools/run.py kernel mutants [--vectors FILE]
    python tools/run.py kernel reader --vectors FILE
    python tools/run.py kernel restore --simulator PATH --build-receipt FILE

- `vectors`: compiles [KernelVectors.v](../../quickchick/KernelVectors.v) in the proof
  gate's switch against its `Require` closure ([PartitionContext.v](../../../proofs/PartitionContext.v),
  [CyclicExecutive.v](../../../proofs/CyclicExecutive.v), and
  [KernelInstance.v](../../../proofs/KernelInstance.v)) and emits generated test vectors.
- `check`: compiles the host model of [kernel/](../../../kernel/) and checks all `kx`,
  `kc`, `kr`, `kq`, and `ke` vector lines, release expectations (R-11-014a, R-11-014d),
  and section 7 consumer refusal controls, then checks `kt` lines against
  [vos/kernelrun.py](../kernelrun.py).
- `mutants`: runs seeded defects in the kernel C and trace reader through both
  differentials ([vos/seeded.py](../seeded.py)), crediting kills by expectation kind
  (Gallina vector, consumer control, or release expectation).
- `reader`: runs the trace reader alone over an existing vector file.
- `restore`, `effects`, `protected`, `loan`, and `target`: run target-level scalar
  experiments and controls on the golden emulator.
"""

import argparse
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast
from unittest import mock

from vos import (
    cli,
    copy_loan,
    env,
    gallina,
    kernel_effects,
    kernel_restore,
    kernel_target,
    kernelrun,
    receipts,
    seeded,
)
from vos.corpus import find_root

HARNESS: Final = gallina.KERNEL
VECTORS: Final = "kernel-vectors.txt"
KERNEL: Final = "kernel"
SOURCES: Final[tuple[str, ...]] = ("src/executive.c", "src/context.c", "src/partition.c")
HOST_HARNESS: Final = "test/host_vectors.c"
CFLAGS: Final[tuple[str, ...]] = (
    "-std=c17", "-O1", "-Wall", "-Wextra",
    "-Wstrict-prototypes", "-Werror", "-pedantic", "-DVOS_HOST_MODEL")
C_FAMILIES: Final[tuple[str, ...]] = ("kx", "kc", "kr", "kq", "ke")
READER_FAMILIES: Final[tuple[str, ...]] = ("c", "b", "f", "run")
WAITS: Final = ("target evidence waits on M1.2f's accepted backend, M1.7's target path "
                "and M3.5's handoff; milestone_acceptance: open")


def emit(root: Path, work: Path, out: list[str]) -> list[str] | None:
    """Stage, compile the harness closure, and read the vectors it prints."""
    found = gallina.prover(gallina.VECTOR_SWITCH)
    if found is None:
        out.append(f"FAIL no prover in the {gallina.VECTOR_SWITCH} switch, the proof "
                   "gate's; `run.py provision --apply` imports it")
        return None
    gallina.stage(root, work)
    harness = work / "harness" / HARNESS
    if not harness.is_file():
        out.append(f"FAIL there is no harness at {gallina.HARNESS_DIR}/{HARNESS}")
        return None
    try:
        for wave in gallina.closure(work, harness):
            for source in wave:
                if source == harness:
                    continue
                done = gallina.compile_checked(found, work, source)
                if done.returncode != 0:
                    out.append(f"FAIL {source.name} did not compile:\n"
                               f"{(done.stderr or done.stdout).strip()}")
                    return None
        lines, said = gallina.vectors(found, work, harness)
    except (gallina.CompileTimeout, gallina.CompileSignalled) as stopped:
        out.append(gallina.stopped_failure(stopped))
        return None
    if said:
        out.append(f"FAIL {HARNESS} did not run:\n{said}")
        return None
    out.append(f"   {gallina.version(found)} in the {gallina.VECTOR_SWITCH} switch")
    return lines


def _vectors_file(args: argparse.Namespace, root: Path, work: Path,
                  out: list[str]) -> Path | None:
    if args.vectors:
        path = Path(args.vectors)
        if not path.is_file():
            out.append(f"FAIL no vector file at {path}")
            return None
        out.append(f"   vectors read from {path}")
        return path
    lines = emit(root, work / "gallina", out)
    if lines is None:
        return None
    path = gallina.write(lines, work / VECTORS)
    out.append(f"   {len(lines)} vector(s) written to {path}")
    return path


def c_compiler() -> str | None:
    return shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")


def build_host(kernel: Path, binary: Path, cc: str) -> subprocess.CompletedProcess[str]:
    """Compile the kernel sources and host harness in the host model."""
    binary.parent.mkdir(parents=True, exist_ok=True)
    argv = [cc, *CFLAGS, "-I", str(kernel / "include"),
            *(str(kernel / s) for s in SOURCES), str(kernel / HOST_HARNESS),
            "-o", str(binary)]
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", check=False)


def run_host(binary: Path, vectors: Path) -> subprocess.CompletedProcess[str]:
    with vectors.open("rb") as stdin:
        return subprocess.run([str(binary)], stdin=stdin, capture_output=True,
                              check=False, timeout=600, encoding="utf-8",
                              errors="replace")


# Host harness expectation kinds in kill-credit priority order.
GALLINA: Final = "Gallina-vector"
CONTROL: Final = "fixed consumer control"
EXPECTATION: Final = "harness release expectation"
_TOTALS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (GALLINA, re.compile(r"^FAIL (\d+) disagreement\(s\) between the kernel C",
                         re.MULTILINE)),
    (CONTROL, re.compile(r"^FAIL (\d+) consumer check\(s\)", re.MULTILINE)),
    (EXPECTATION, re.compile(r"^FAIL (\d+) release expectation\(s\)", re.MULTILINE)),
)


def movement(said: str) -> dict[str, int]:
    """Parse disagreement totals by expectation kind from host harness output."""
    return {kind: sum(int(n) for n in pattern.findall(said)) for kind, pattern in _TOTALS}


def deciding_kind(moved: dict[str, int]) -> str | None:
    """Return the highest-priority expectation kind with a non-zero count, or None."""
    for kind, _ in _TOTALS:
        if moved.get(kind, 0):
            return kind
    return None


def reader_verdict(lines: list[str], out: list[str]) -> bool:
    """Check `kt` lines against the trace reader; return True if all non-empty families agree."""
    try:
        counts, found = kernelrun.check_vectors(lines)
    except (kernelrun.TraceError, ValueError) as err:
        out.append(f"FAIL the reader could not read a vector: {err}")
        return False
    out.append("   reader: " + "  ".join(f"kt {name} {count}" for name, count in counts.items()))
    empty = [name for name in READER_FAMILIES if counts.get(name, 0) == 0]
    out.extend(f"FAIL family kt {name} carried no line; an empty comparison decides nothing"
               for name in empty)
    out.extend(f"DIFFER kt {d.family} line {d.line} column {d.column}: "
               f"Gallina {int(d.gallina)}, reader {int(d.reader)}" for d in found[:20])
    if found:
        out.append(f"FAIL {len(found)} disagreement(s) between the reader and "
                   "KernelInstance.v")
    return not found and not empty


def _lane_work() -> Path:
    e = env.load()
    return e.lane_root / KERNEL


def cmd_vectors(args: argparse.Namespace) -> int:
    """Emit the Gallina vectors and print a sample."""
    root = find_root()
    work = _lane_work()
    out: list[str] = [f"== {HARNESS} against its Require closure"]
    with env.hold_lock(work, "a kernel vector run"):
        lines = emit(root, work / "gallina", out)
        if lines is None:
            print("\n".join(out))
            return 1
        path = gallina.write(lines, work / VECTORS)
    out.append(f"   {len(lines)} vector(s) written to {path}")
    out.extend(f"     {line[:160]}" for line in lines[:args.show])
    out.append(f"ok the Gallina front answered {len(lines)} generated inputs")
    print("\n".join(out))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """Run both C and trace-reader differentials over a vector file."""
    root = find_root()
    work = _lane_work()
    out: list[str] = ["== the kernel instance against the Gallina front"]
    with env.hold_lock(work, "a kernel vector run"):
        vectors = _vectors_file(args, root, work, out)
        if vectors is None:
            print("\n".join(out))
            return 1
        cc = c_compiler()
        c_ok = False
        if cc is None:
            out.append("FAIL no C compiler on this lane's PATH (cc, gcc or clang)")
        else:
            binary = work / "host_vectors"
            built = build_host(root / KERNEL, binary, cc)
            if built.returncode != 0:
                out.append(f"FAIL the kernel C did not compile under {cc}:\n"
                           f"{(built.stderr or built.stdout).strip()}")
            else:
                ran = run_host(binary, vectors)
                out.extend(f"   {line}" if not line.startswith(("ok", "FAIL")) else line
                           for line in ran.stdout.splitlines())
                c_ok = ran.returncode == 0
        lines = vectors.read_text(encoding="utf-8").splitlines()
        r_ok = reader_verdict(lines, out)
    out.append(f"   {WAITS}")
    if c_ok and r_ok:
        out.append("ok the kernel C and the trace reader agree with the Gallina front")
        print("\n".join(out))
        return 0
    print("\n".join(out))
    return 1


def cmd_reader(args: argparse.Namespace) -> int:
    """Run the trace reader differential over an existing vector file."""
    path = Path(args.vectors)
    out: list[str] = ["== the trace reader against KernelInstance.v"]
    if not path.is_file():
        print(f"FAIL no vector file at {path}")
        return 1
    ok = reader_verdict(path.read_text(encoding="utf-8").splitlines(), out)
    if ok:
        out.append("ok the reader agrees with KernelInstance.v on every kt line")
    print("\n".join(out))
    return 0 if ok else 1


@dataclass(frozen=True)
class CMutant:
    """Seeded source defect in the kernel C."""

    name: str
    path: str
    old: str
    new: str

    @property
    def what(self) -> str:
        return f"C {self.name} ({self.path})"


C_MUTANTS: Final[tuple[CMutant, ...]] = (
    CMutant("restore truncated to the low registers", "src/context.c",
            "for (uint32_t r = 0; r < VOS_REGISTER_COUNT; r++) {\n    post->reg[r] = succ->reg[r];",
            "for (uint32_t r = 0; r < 16u; r++) {\n    post->reg[r] = succ->reg[r];"),
    CMutant("restore dropping the validity tag", "src/context.c",
            "post->reg[r] = succ->reg[r];", "post->reg[r].value = succ->reg[r].value;"),
    CMutant("switch exempting a nameable CSR", "src/context.c",
            "    if (row->nameable) {", "    if (row->nameable && i != 0u) {"),
    CMutant("zeroize written as a restore", "src/context.c",
            "post->csr[i] = 0;", "post->csr[i] = succ->csr[i];"),
    CMutant("switch carrying a predecessor CSR", "src/context.c",
            "} else {\n        post->csr[i] = succ->csr[i];",
            "} else {\n        post->csr[i] = pre->csr[i];"),
    CMutant("static pending arm reading the whole file", "src/context.c",
            "return succ->pending & m->pending_static_mask;", "return succ->pending;"),
    CMutant("rotation omitting the restorable restore", "src/context.c",
            "if (row->nameable && !row->zeroized) {\n      post->csr[i] = succ->csr[i];",
            "if (row->nameable && !row->zeroized) {\n      post->csr[i] = pre->csr[i];"),
    CMutant("rotation ignoring R-07-037c's arm", "src/context.c",
            "if (m->rotation_swaps_pending) {", "if (0) {"),
    CMutant("filter ignoring the bitmap", "src/context.c",
            "return vos_cap_tag(c) && !vos_bitmap_marks(bm, vos_cap_base(c));",
            "return vos_cap_tag(c) && bm != 0;"),
    CMutant("sanitized check skipping register 1", "src/context.c",
            "for (uint32_t r = 1u; r < VOS_REGISTER_COUNT; r++) {\n    if (vos_cap_tag",
            "for (uint32_t r = 2u; r < VOS_REGISTER_COUNT; r++) {\n    if (vos_cap_tag"),
    CMutant("sanitized check stopping before register 31", "src/context.c",
            "for (uint32_t r = 1u; r < VOS_REGISTER_COUNT; r++) {\n    if (vos_cap_tag",
            "for (uint32_t r = 1u; r + 1u < VOS_REGISTER_COUNT; r++) {\n    if (vos_cap_tag"),
    CMutant("completion reading the epoch", "src/context.c",
            "&& c->loans_cancelled && c->device_boundary_reached;",
            "&& c->loans_cancelled && c->epoch_advanced;"),
    CMutant("completion omitting the loan condition", "src/context.c",
            "&& c->loans_cancelled && c->device_boundary_reached;",
            "&& c->device_boundary_reached;"),
    CMutant("slot interval closed at its end", "src/executive.c",
            "instant < s->offset + s->width", "instant <= s->offset + s->width"),
    CMutant("disjointness strict at the boundary", "src/executive.c",
            "if (s->offset + s->width <= t->offset) {", "if (s->offset + s->width < t->offset) {"),
    CMutant("in-frame check strict at the frame's end", "src/executive.c",
            "return s->offset + s->width <= major_frame;",
            "return s->offset + s->width < major_frame;"),
    CMutant("executive wrapping one entry late", "src/executive.c",
            "if (next >= f->slot_count) {", "if (next > f->slot_count) {"),
    CMutant("release ignoring the slot's offset", "src/executive.c",
            "const uint64_t origin = f->phase_offset + offset;",
            "const uint64_t origin = f->phase_offset;"),
    CMutant("validation accepting overlapping slots", "src/executive.c",
            "if (!vos_frame_pairwise_disjoint(f)) {", "if (0) {"),
    CMutant("no planned-successor check", "src/partition.c",
            "if (p < 0 || !d->partitions[p].has_context) {", "if (p < 0) {"),
    CMutant("hart identity not checked", "src/partition.c",
            "if (d->hart_id != hart_id) {", "if (d->hart_id != hart_id && d == 0) {"),
    CMutant("switch text allowed inside a partition", "src/partition.c",
            "if (!vos_extent_separated(&d->switch_text, &d->partitions[a].text)) {",
            "if (0) {"),
    CMutant("readability skipping the pairwise check", "src/partition.c",
            "if (!vos_extent_compatible(&d->partitions[a].text, &d->partitions[b].text)) {",
            "if (0) {"),
    CMutant("extent compatibility ignoring equal extents", "src/partition.c",
            "return vos_extent_equal(a, b) || vos_extent_separated(a, b);",
            "return vos_extent_separated(a, b);"),
    CMutant("extent separation strict at the boundary", "src/partition.c",
            "return a->top <= b->base || b->top <= a->base;",
            "return a->top < b->base || b->top < a->base;"),
    CMutant("within closed at the extent's top", "src/partition.c",
            "return e->base <= address && address < e->top;",
            "return e->base <= address && address <= e->top;"),
    CMutant("a tenant's second partition not refused", "src/partition.c",
            "if (d->partitions[i].tenant == d->partitions[j].tenant) {", "if (0) {"),
)

# Kill reported when the harness crashes or exits without incrementing any total.
HARNESS_EXIT: Final = "harness exit"


def run_c_mutant(mutant: CMutant, kernel: Path, scratch: Path, vectors: Path,
                 cc: str) -> tuple[seeded.Verdict, str | None]:
    """Run one C mutant through the host harness and return its verdict and deciding kind."""
    source = (kernel / mutant.path).read_text(encoding="utf-8")
    if source.count(mutant.old) != 1:
        return seeded.Verdict(mutant, seeded.UNSEEDED,
                              f"the seed occurs {source.count(mutant.old)} times, "
                              "not once"), None
    tree = scratch / "kernel"
    if tree.exists():
        shutil.rmtree(tree)
    shutil.copytree(kernel, tree)
    (tree / mutant.path).write_text(source.replace(mutant.old, mutant.new),
                                    encoding="utf-8", newline="\n")
    binary = scratch / "mutant"
    built = build_host(tree, binary, cc)
    if built.returncode != 0:
        return seeded.Verdict(mutant, seeded.STILLBORN, "did not compile"), None
    ran = run_host(binary, vectors)
    moved = movement(ran.stdout)
    total = sum(moved.values())
    if ran.returncode == 0:
        return seeded.Verdict(mutant, seeded.SURVIVED, "every line still agreed"), None
    kind = deciding_kind(moved)
    if ran.returncode == 1 and kind is not None:
        spread = ", ".join(f"{moved[k]} {k}" for k, _ in _TOTALS if moved[k])
        return seeded.Verdict(mutant, seeded.KILLED,
                              f"decided by the {kind}: {spread}", total), kind
    return seeded.Verdict(mutant, seeded.KILLED,
                          f"harness exit {ran.returncode} with {total} reported line(s)",
                          total), HARNESS_EXIT


@dataclass(frozen=True)
class ReaderMutant:
    """Seeded defect in [vos/kernelrun.py](../kernelrun.py)."""

    name: str
    attribute: str
    replacement: Callable[..., object]

    @property
    def what(self) -> str:
        return f"reader {self.name} ({self.attribute})"


def _first_write(register: int, burst: Sequence[kernelrun.Record]
                 ) -> tuple[int, int] | None:
    for kind, fields in burst:
        if kind == "X" and fields[0] == register:
            return (fields[1], fields[2])
    return None


def _truncated(succ: kernelrun.Image, burst: Sequence[kernelrun.Record]) -> bool:
    for register in range(1, 16):
        value, tag = succ.registers[register]
        if kernelrun.last_register_write(register, burst) != (int(tag), value):
            return False
    return True


def _tagless(succ: kernelrun.Image, burst: Sequence[kernelrun.Record]) -> bool:
    for register in range(1, kernelrun.REGISTER_COUNT):
        last = kernelrun.last_register_write(register, burst)
        if last is None or last[1] != succ.registers[register][0]:
            return False
    return True


def _exempting(roster: Sequence[kernelrun.CsrRow], succ: kernelrun.Image,
               burst: Sequence[kernelrun.Record], zero_word: int = 0) -> bool:
    for row in [r for r in roster if r.nameable][1:]:
        if kernelrun.last_csr_write(row.csr, burst) != kernelrun.csr_target(
                row, succ, zero_word):
            return False
    return True


def _late_result(register: int, records: Sequence[kernelrun.Record]) -> bool:
    for kind, fields in records:
        if kind == "X" and fields[0] == register:
            return fields[1] == 0
    return False


def _unordered(switch_text: kernelrun.Extent, frame: kernelrun.Frame,
               records: Sequence[kernelrun.Record]) -> bool:
    visits = kernelrun.slot_visits(kernelrun.sites(switch_text, frame, records))
    return sorted(visits, key=_extent_key) == sorted(frame.extents, key=_extent_key)


def _extent_key(extent: kernelrun.Extent) -> tuple[int, int]:
    return (extent.base, extent.top)


def _no_astray(switch_text: kernelrun.Extent, frame: kernelrun.Frame,
               records: Sequence[kernelrun.Record]) -> bool:
    visits = kernelrun.sites(switch_text, frame, records)
    return sum(1 for s in visits if s[0] == "switch") == len(frame.extents)


def _declared_multiplicity(switch_text: kernelrun.Extent, frame: kernelrun.Frame,
                           records: Sequence[kernelrun.Record]) -> bool:
    visits = kernelrun.slot_visits(kernelrun.sites(switch_text, frame, records))
    return all(visits.count(e) == frame.extents.count(e)
               for e in frame.extents[:frame.reserved])


def _registers_once(roster: Sequence[kernelrun.CsrRow],
                    burst: Sequence[kernelrun.Record]) -> bool:
    return all(sum(1 for kind, f in burst if kind == "X" and f[0] == register) == 1
               for register in range(1, kernelrun.REGISTER_COUNT))


def _any_csr(roster: Sequence[kernelrun.CsrRow],
             burst: Sequence[kernelrun.Record]) -> bool:
    return all(0 < f[0] < kernelrun.REGISTER_COUNT for kind, f in burst if kind == "X")


def _readable_ignoring_switch(switch_text: kernelrun.Extent, frame: kernelrun.Frame) -> bool:
    extents = frame.extents
    return all(a.compatible(b) for i, a in enumerate(extents) for b in extents[i + 1:])


def _readable_ignoring_pairs(switch_text: kernelrun.Extent, frame: kernelrun.Frame) -> bool:
    return all(switch_text.separated(e) for e in frame.extents)


READER_MUTANTS: Final[tuple[ReaderMutant, ...]] = (
    ReaderMutant("restore truncated to the low registers accepted",
                 "register_burst_total", _truncated),
    ReaderMutant("validity tag not compared", "register_burst_total", _tagless),
    ReaderMutant("a nameable CSR exempted", "csr_burst_total", _exempting),
    ReaderMutant("the first write compared instead of the last", "last_register_write",
                 _first_write),
    ReaderMutant("attempt coverage not required", "attempts_cover", lambda w, a: True),
    ReaderMutant("a result after the next retire accepted", "next_result_untagged",
                 _late_result),
    ReaderMutant("slot order not compared", "switches_in_table_order", _unordered),
    ReaderMutant("a retire outside every extent ignored", "no_unnamed_switch", _no_astray),
    ReaderMutant("reserved visits counted against the whole table",
                 "reserved_entered_once", _declared_multiplicity),
    ReaderMutant("exactly-once blind to CSRs", "burst_writes_exactly_once", _registers_once),
    ReaderMutant("CSR names not read", "burst_carries_nothing_else", _any_csr),
    ReaderMutant("duplicate attempt sites admitted", "well_formed_attempts",
                 lambda a: all(0 < x.register < kernelrun.REGISTER_COUNT for x in a)),
    ReaderMutant("readability not checked", "extents_are_readable", lambda s, f: True),
    ReaderMutant("switch text meeting a tenant's text accepted", "extents_are_readable",
                 _readable_ignoring_switch),
    ReaderMutant("overlapping tenant texts accepted", "extents_are_readable",
                 _readable_ignoring_pairs),
)


def run_reader_mutant(mutant: ReaderMutant, lines: list[str]) -> seeded.Verdict:
    if not hasattr(kernelrun, mutant.attribute):
        return seeded.Verdict(mutant, seeded.UNSEEDED,
                              f"kernelrun has no attribute {mutant.attribute}")
    with mock.patch.object(kernelrun, mutant.attribute, mutant.replacement):
        try:
            _, found = kernelrun.check_vectors(lines)
        except (kernelrun.TraceError, ValueError) as err:
            return seeded.Verdict(mutant, seeded.KILLED, f"the reader raised: {err}")
    if found:
        return seeded.Verdict(mutant, seeded.KILLED,
                              f"{len(found)} disagreement(s), first at line {found[0].line} "
                              f"column {found[0].column}", len(found))
    return seeded.Verdict(mutant, seeded.SURVIVED, "every kt line still agreed")


def cmd_mutants(args: argparse.Namespace) -> int:
    """Run all seeded C and trace-reader defects through their differentials."""
    root = find_root()
    work = _lane_work()
    out: list[str] = ["== seeded defects in the kernel C and the trace reader"]
    with env.hold_lock(work, "a kernel vector run"):
        vectors = _vectors_file(args, root, work, out)
        if vectors is None:
            print("\n".join(out))
            return 1
        cc = c_compiler()
        if cc is None:
            out.append("FAIL no C compiler on this lane's PATH (cc, gcc or clang)")
            print("\n".join(out))
            return 1
        lines = vectors.read_text(encoding="utf-8").splitlines()
        decided: list[tuple[seeded.Verdict, str | None]] = []
        with tempfile.TemporaryDirectory(prefix="kernel-mutant-", dir=work) as scratch:
            decided.extend(run_c_mutant(c_mutant, root / KERNEL, Path(scratch), vectors, cc)
                           for c_mutant in C_MUTANTS)
        for r_mutant in READER_MUTANTS:
            verdict = run_reader_mutant(r_mutant, lines)
            decided.append((verdict, GALLINA if verdict.outcome == seeded.KILLED else None))
    verdicts = [verdict for verdict, _ in decided]
    scope = seeded.Scope(population_size=len(verdicts), sample_size=len(verdicts))
    code = seeded.summarize(out, verdicts, "the kernel instance's authored defects",
                            oracle_named(decided), scope)
    print("\n".join(out))
    return code


def oracle_named(decided: Sequence[tuple[seeded.Verdict, str | None]]) -> str:
    """Format the closing summary label with kills credited by expectation kind."""
    credited = {kind: 0 for kind, _ in _TOTALS}
    credited[HARNESS_EXIT] = 0
    for verdict, kind in decided:
        if verdict.outcome == seeded.KILLED and kind is not None:
            credited[kind] += 1
    spread = ", ".join(f"{n} by {kind}" for kind, n in credited.items() if n)
    return f"kernel differential ({spread or 'no kill'})"


def cmd_protected(args: argparse.Namespace) -> int:
    """Exercise actual emitted nonempty protected frames with the contained producer."""
    e = env.load(toolchain=False)
    out = Path(args.out) if args.out else e.lane_root / "kernel-protected"
    with env.hold_lock(out, "kernel protected"):
        try:
            report = kernel_effects.protected_run(e.root, Path(args.ccomp), Path(args.compiler_config),
                Path(args.boundary_runner), Path(args.simulator), Path(args.build_receipt), out, args.timeout)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            receipts.write(out / "report.json", {"status": "failed", "ok": False, "error": str(error)})
            print(f"FAIL protected scalar frames: {error}")
            return 1
    print(f"protected scalar frames: {report['ok']}; {report['observations']}")
    print(out / "report.json")
    return 0 if report["ok"] else 1


def cmd_loan(args: argparse.Namespace) -> int:
    """Exercise private slot validation and complete bounded holder cleanup."""
    e = env.load(toolchain=False)
    out = Path(args.out) if args.out else e.lane_root / "copy-loan"
    with env.hold_lock(out, "private copy loan target controls"):
        report = copy_loan.run(e.root, Path(args.ccomp), Path(args.compiler_config),
                               Path(args.simulator), Path(args.build_receipt), out, args.timeout)
    print(out / "report.json")
    print(report["limits"])
    return 0 if report["ok"] else 1


def cmd_effects(args: argparse.Namespace) -> int:
    """Run the bounded trap/save/restart experiment in this native lane."""
    e = env.load(toolchain=False)
    out = Path(args.out) if args.out else e.lane_root / "kernel-effects"
    simulator = Path(args.simulator) if args.simulator else e.simulator
    with env.hold_lock(out, "kernel effects"):
        try:
            report = kernel_effects.run(e.root, simulator, Path(args.build_receipt),
                                        out, args.timeout)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            receipts.write(out / "report.json", {"status": "failed", "ok": False,
                                                  "error": str(error)})
            print(f"FAIL scalar effects: {error}")
            return 1
    for case in cast(list[dict[str, object]], report["cases"]):
        print(f"{case['name']}: {case['matched']} HTIF {case['htif']} {case['code']}")
    print(out / "report.json")
    return 0 if report["ok"] else 1


def cmd_restore(args: argparse.Namespace) -> int:
    """Focused target experiment for the scalar final restore primitive."""
    e = env.load(toolchain=False)
    simulator = Path(args.simulator) if args.simulator else e.simulator
    if not simulator.is_file():
        print(f"FAIL no simulator at {simulator}; supply --simulator or build this lane")
        return 1
    out = Path(args.out) if args.out else e.lane_root / "kernel-restore"
    try:
        report = kernel_restore.run(e.root, simulator, out, args.timeout, Path(args.build_receipt))
    except (OSError, ValueError) as error:
        print(f"FAIL scalar restore: {error}")
        return 1
    for row in report["cases"]:
        state = "PASS" if row["matched"] else "FAIL"
        print(f"{state} {row['name']}: HTIF {row['htif']} {row['htif_code']}")
    print(f"scalar restore target controls; milestone_acceptance: open; {out / 'report.json'}")
    return 0 if report["ok"] else 1


def cmd_target(args: argparse.Namespace) -> int:
    """Compile and run the finite scalar kernel composition."""
    e = env.load(toolchain=False)
    out = Path(args.out) if args.out else e.lane_root / "kernel-target"
    with env.hold_lock(out, "kernel target"):
        return _run_target(args, e, out)


def _run_target(args: argparse.Namespace, e: env.Environment, out: Path) -> int:
    receipts.write(out / "report.json", {"status": "incomplete", "ok": False})
    try:
        report = kernel_target.run(e.root, Path(args.ccomp), args.ccomp_arg,
                                   Path(args.simulator), Path(args.build_receipt), out, args.timeout)
        _frozen_target(args, e.root, out, bool(report["ok"]))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        receipts.write(out / "report.json", {"status": "failed", "ok": False, "error": str(error)})
        print(f"FAIL kernel target: {error}")
        return 1
    report["status"] = "passed" if report["ok"] else "failed"
    receipts.write(out / "report.json", report)
    print(f"kernel target: HTIF {report['htif']} {report['htif_code']}; {report['observations']}")
    for case in cast(list[dict[str, object]], report["controls"]):
        print(f"{'PASS' if case['matched'] else 'FAIL'} {case['name']}: "
              f"HTIF {case['htif']} {case['htif_code']}; decisive {case['decisive']}")
    print(f"milestone_acceptance: open; {out / 'report.json'}")
    return 0 if report["ok"] else 1


def _frozen_target(args: argparse.Namespace, root: Path, out: Path, accepted: bool) -> None:
    if not (args.export or args.check):
        return
    member = (root / (args.export or args.check)).resolve()
    if not member.is_relative_to(root.resolve()):
        raise ValueError("the corpus member must be inside this checkout")
    snapshot = (out / "corpus.s").read_bytes()
    if args.export and accepted:
        member.parent.mkdir(parents=True, exist_ok=True)
        member.write_bytes(snapshot)
    if args.check and (not member.is_file() or member.read_bytes() != snapshot):
        raise ValueError("the frozen kernel corpus source differs from the actual released image")


COMMANDS: cli.Table = {
    "vectors": (cmd_vectors, "compile KernelVectors.v against its closure; print vectors"),
    "check": (cmd_check, "the kernel C and the trace reader against the vectors"),
    "mutants": (cmd_mutants, "authored defects through both differentials"),
    "reader": (cmd_reader, "the trace reader alone over a vector file on disk"),
    "protected": (cmd_protected, "actual contained nested sentry frames and timer retirement"),
    "loan": (cmd_loan, "private grant-slot validation and complete borrower holder cleanup"),
    "effects": (cmd_effects, "scalar trap save and crash-only restart target controls"),
    "restore": (cmd_restore, "generated scalar restore controls on the golden emulator"),
    "target": (cmd_target, "compiled scalar kernel under signed M-mode handoff"),
}


def _flags(name: str, sub: argparse.ArgumentParser) -> None:
    if name in {"protected", "loan"}:
        sub.add_argument("--ccomp", metavar="PATH", required=True, help="accepted contained compiler")
        sub.add_argument("--compiler-config", metavar="FILE", required=True,
                         help="contained compiler configuration")
        if name == "protected":
            sub.add_argument("--boundary-runner", metavar="PATH", required=True,
                             help="contained run_timer.py producer runner")
        sub.add_argument("--simulator", metavar="PATH", required=True, help="golden emulator executable")
        sub.add_argument("--build-receipt", metavar="FILE", required=True,
                         help="successful model-source build receipt")
        sub.add_argument("--out", metavar="DIR", help="native output directory with fresh campaign children")
        sub.add_argument("--timeout", metavar="SECONDS", type=int, default=180,
                         help="seconds per contained campaign")
    if name == "target":
        sub.add_argument("--ccomp", metavar="PATH", required=True, help="accepted contained compiler")
        sub.add_argument("--ccomp-arg", metavar="ARG", action="append", default=[], help="compiler argument")
        sub.add_argument("--simulator", metavar="PATH", required=True, help="golden emulator executable")
        sub.add_argument("--build-receipt", metavar="FILE", required=True,
                         help="successful source-bound model build")
        sub.add_argument("--out", metavar="DIR", help="native output directory in this lane")
        sub.add_argument("--timeout", metavar="SECONDS", type=int, default=120, help="seconds per process")
        frozen = sub.add_mutually_exclusive_group()
        frozen.add_argument("--export", nargs="?", const="corpus/kernel-instance.s",
                            help="write the accepted released-image corpus source")
        frozen.add_argument("--check", nargs="?", const="corpus/kernel-instance.s",
                            help="require the corpus source to match a fresh target run")
    if name in ("restore", "effects"):
        sub.add_argument("--simulator", metavar="PATH", help="explicit golden emulator executable")
        sub.add_argument("--build-receipt", metavar="FILE", required=True,
                         help="successful model build receipt binding simulator and model sources")
        sub.add_argument("--out", metavar="DIR",
                         help="output directory (default: this lane's kernel-restore/)")
        sub.add_argument("--timeout", metavar="SECONDS", type=int, default=60,
                         help="seconds per target control")
    if name == "vectors":
        sub.add_argument("--show", type=int, default=3, metavar="N",
                         help="print the first N vectors as a sample")
    if name in ("check", "mutants"):
        sub.add_argument("--vectors", metavar="FILE",
                         help="read this vector file instead of emitting one")
    if name == "reader":
        sub.add_argument("--vectors", metavar="FILE", required=True,
                         help="the vector file to read")


def main(argv: list[str] | None = None) -> int:
    return cli.dispatch(__doc__, COMMANDS, argv, _flags, prog="run.py kernel")
