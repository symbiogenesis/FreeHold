# SPDX-License-Identifier: Apache-2.0
"""Drive the [replacement RVFI checks](../../docs/assurance/rtl-cosimulation-harness.md#replacement-instruction-checks)
with register effects observed on Sail.
"""

from collections.abc import Iterable, Iterator, Sequence
from itertools import batched, product
from typing import TYPE_CHECKING

from vos import asm, bmc, dialect, image, receipts, rtltrace, trace

if TYPE_CHECKING:
    from pathlib import Path

    from vos import env, rtl_execution

type Pair = tuple[int, int]


def operands() -> Iterator[Pair]:
    """Cross both signed boundaries, high-only divisors and every byte selector per lane."""
    values = (0, 1, 2, 3, 6, 7, -1, -2, -6, -7, 1 << 31, (1 << 31) - 1, 1 << 32,
              (1 << 32) + 3, (1 << 32) - 1, 1 << 63, (1 << 63) - 1)
    words = tuple(value % (1 << 64) for value in values)
    yield from product(words, words)
    for selector in range(256):
        yield 0xF1E2D3C4B5A69788, sum(
            ((selector + 31 * lane) % 256) << (8 * lane) for lane in range(8))


def instructions() -> list[str]:
    """The exhaustive key comparison in the bench requires distinct three-register forms."""
    if wrong := bmc.findings():
        raise ValueError(", ".join(wrong))
    names = sorted(bmc.MODELS_OWED)
    keys: set[int] = set()
    for name in names:
        row = dialect.TABLE[name]
        if row.mask != 0xFE00707F or row.requires or row.word in keys:
            raise ValueError(f"unexpected or repeated R-type encoding for {name}")
        keys.add(row.word)
    if not names:
        raise ValueError("no replacement instruction models")
    return names


def program(pairs: Iterable[Pair], *, scalar: bool = False) -> asm.Assembler:
    names = instructions()
    lines = [".text", "_start:", "cmove c4, c1"]
    for left, right in pairs:
        lines.extend((f"li x5, 0x{left:016x}", f"li x29, 0x{right:016x}"))
        lines.extend(f"{name} x12, x5, x29" for name in names)
    lines.extend(("li t0, 1", "li t1, tohost", "csetaddr c31, c4, t1", "sd t0, 0(c31)",
                  "halt:", "j halt", ".data", ".align 3", "tohost:", ".dword 0"))
    return asm.Assembler("\n".join(lines) + "\n", "models.s",
                         data_base=asm.DATA_BASE if scalar else asm.TEXT_BASE + 0x10000)


def vectors(sites: Sequence[asm.Site], records: Iterable[str], pairs: Sequence[Pair]) -> list[str]:
    """Require each selected word exactly once, with the requested inputs and one integer write."""
    names = instructions()
    targets = [site for site in sites if site.opcode in names]
    if not pairs or len(targets) != len(names) * len(pairs):
        raise ValueError("incomplete replacement instruction population")
    addresses = {site.address for site in targets}
    regs: dict[int, int] = {}
    rows = []
    for group in trace.instruction_groups(records):
        _, pc, word = group[0].split()
        if any(line.startswith("T ") for line in group[1:]):
            raise ValueError(f"unexpected trap at {pc}")
        if int(pc, 16) in addresses:
            index = len(rows)
            if index >= len(targets):
                raise ValueError(f"extra replacement instruction at {pc}")
            site = targets[index]
            name = names[index % len(names)]
            if (site.address != int(pc, 16) or site.opcode != name or site.word != int(word, 16)
                    or site.word != dialect.encode(name, [12, 5, 29], site.address)):
                raise ValueError(f"wrong retirement for {name} at {pc}")
            left, right = pairs[index // len(names)]
            if (regs.get(5), regs.get(29)) != (left, right):
                raise ValueError(f"wrong operand at {pc}")
            if len(group) != 2 or not group[1].startswith("X 12 0 "):
                raise ValueError(f"wrong effect at {pc}")
            rows.append(f"{word} {left:016x} {right:016x} {group[1].split()[-1]}\n")
        for effect in group[1:]:
            if effect.startswith("X "):
                _, reg, tag, bits = effect.split()
                if tag == "0":
                    regs[int(reg)] = int(bits, 16)
                else:
                    regs.pop(int(reg), None)
    if len(rows) != len(targets):
        raise ValueError("missing replacement retirements")
    return rows


def execute(lane: env.Environment, elf: Path, pairs: Sequence[Pair], *,
            scalar: bool = False) -> tuple[rtl_execution.Program, list[str]]:
    """Bind the observed writes to the same image handed to the RTL reader."""
    from vos import rtl_execution
    from vos.cli import model

    assembler = program(pairs, scalar=scalar)
    sections, symbols, entry = assembler.assemble(record_sites=True)
    executable = image.elf_bytes(sections, symbols, entry)
    elf.write_bytes(executable)
    status, detail, records = model._run_member(lane, lane.profile, elf, 60)
    if status != "PASS" or records is None or executable != elf.read_bytes():
        raise ValueError(f"{elf.name}: Sail execution failed or ELF changed{detail}")
    observed = vectors(assembler.sites, records, pairs)
    return rtl_execution.Program(elf.stem, executable, symbols["tohost"][1], symbols["halt"][1], records), observed


def compare_scalar(lane: env.Environment, binary: Path, work: Path) -> dict[str, object]:
    """Bound each reset-to-exit run, including the worst-case divider operation per word."""
    from vos import rtl_execution

    work.mkdir()
    runs = []
    rows: list[str] = []
    for index, pairs in enumerate(batched(operands(), 7, strict=False)):
        name = f"batch-{index:03d}"
        case, observed = execute(lane, work / f"{name}.elf", pairs, scalar=True)
        capture = rtl_execution._simulate(binary, work / name, case, False)
        verdict = rtltrace.compare_normalized_v2(case.golden, capture.wire.splitlines(keepends=True))
        if verdict.hart != 0 or not verdict.complete or capture.samples:
            raise ValueError(f"{name}: unexpected load or retirement comparison: {verdict.line()}")
        rows.extend(observed)
        runs.append({"name": name, "elf_sha256": receipts.digest_bytes(case.elf),
                     "frame_sha256": receipts.digest_bytes(capture.wire),
                     "reference_sha256": trace.CommitDigest(case.golden).hexdigest(),
                     "reference_records": len(case.golden), "writes": len(observed)})
    if not rows:
        raise ValueError("no scalar model executions")
    print(f"PASS replacement models: {len(rows)} register writes in {len(runs)} scalar runs")
    return {"models": instructions(), "vectors": len(rows),
            "vectors_sha256": receipts.digest_bytes("".join(rows).encode("ascii")), "runs": runs}
