# SPDX-License-Identifier: Apache-2.0
"""Run the unchanged packet component at its package placements against the original Sail calls."""

import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from vos import (
    asm,
    boot,
    composition_packet,
    dialect,
    holdfast_guard_branches,
    holdfast_handoff_census,
    holdfast_packet_caller,
    holdfast_packet_entry,
    holdfast_packet_history,
    image,
    receipts,
    trace,
)

type Record = Mapping[str, Any]
_PCC = holdfast_packet_caller._DEVELOPMENT_PCC
_BACK = _PCC | holdfast_packet_caller._BACKWARD
_FORWARD = _PCC | holdfast_packet_caller._FORWARD


def _entry(first: int, target: int, register: int) -> tuple[int, int, int]:
    """Split the PC-relative address between AUIPCC and the signed low immediate."""
    upper = (target - first + 2048) // 4096
    intermediate = first + upper * 4096
    if not 0 <= upper < 1 << 19:
        raise ValueError("packet entry outside caller reach")
    return (dialect.encode("auipcc", [register, upper], first),
            dialect.encode("cincoffsetimm", [register, register, target - intermediate], first + 4), intermediate)


def _derivations(case: Record, base: int, sealed: int | None) -> dict[int, tuple[int, int, int, int, int]]:
    """Locate the optional sealed argument and the final c14 sentry in caller order."""
    guard, resume = case["guard_pc"], case["resume_pc"]
    if type(guard) is not int or type(resume) is not int or guard % 4 or resume % 4:
        raise ValueError("invalid entry derivation addresses")
    first = resume - 16
    sites: dict[int, int] = {}
    if sealed is not None:
        # The sealed argument adds three instructions. Each later grant takes five words.
        registers = [reg for _, reg, _, _ in composition_packet._GUARD_SPECS]
        remaining = len(registers) - 1 - registers.index(sealed)
        sites[first - 4 * (3 + 5 * remaining)] = sealed
    sites[first] = 14
    changes: dict[int, tuple[int, int, int, int, int]] = {}
    for pc, reg in sites.items():
        old_high, old_low, old_cursor = _entry(pc, guard, reg)
        high, low, cursor = _entry(pc, base, reg)
        seal = dialect.encode("csealentry", [reg, reg], pc + 8)
        changes[pc] = reg, old_high, high, _PCC | old_cursor, _PCC | cursor
        changes[pc + 4] = reg, old_low, low, _PCC | guard, _PCC | base
        changes[pc + 8] = reg, seal, seal, _FORWARD | guard, _FORWARD | base
    return changes


def _translate(records: list[str], case: Record, size: int, base: int, *, sealed: int | None = None) -> list[str]:
    """Keep all data addresses and values. Move only code PCs and tagged code pointers."""
    guard = case["guard_pc"]
    delta = base - guard
    site = _derivations(case, base, sealed)
    result: list[str] = []
    visited = []
    for instruction, *effects in trace.instruction_groups(records):
        _, address, bits = instruction.split()
        pc, word = int(address, 16), int(bits, 16)
        if pc in site:
            reg, original, word, before, after = site[pc]
            if int(bits, 16) != original or effects != [f"X {reg} 1 {before:016X}"]:
                raise ValueError("unexpected packet entry derivation")
            effects[0] = f"X {reg} 1 {after:016X}"
            visited.append(pc)
        elif guard <= pc < guard + size:
            pc += delta
            for index, effect in enumerate(effects):
                fields = effect.split()
                if fields[0] in {"X", "W", "R"} and fields[-2] == "1":
                    value = int(fields[-1], 16)
                    # The external caller's return sentry remains at its original address.
                    if guard <= value - _BACK < guard + size:
                        fields[-1] = f"{value + delta:016X}"
                        effects[index] = " ".join(fields)
        result.extend((f"I {pc:016X} {word:08X}", *effects))
    if visited != list(site):
        raise ValueError("incomplete packet entry derivation")
    return result


def _placed(elf: bytes, case: Record, rx: bytes, base: int, *, sealed: int | None = None) -> bytes:
    """Place the package beside the caller and writable load. Omit the original component."""
    loads = image.read_fixed_loads(elf)
    text, data = loads.segments
    guard = case["guard_pc"]
    cut = guard - asm.TEXT_BASE
    if (loads.entry != text.address or text.address != asm.TEXT_BASE or text.flags != image.PF_R | image.PF_X
            or data.address != asm.DATA_BASE or data.flags != image.PF_R | image.PF_W
            or not 0 < cut < len(text.data) or text.data[cut:] != rx):
        raise ValueError("original packet ELF loads differ from the checked component")
    prefix = bytearray(text.data[:cut])
    for pc, (_, original, word, _, _) in _derivations(case, base, sealed).items():
        offset = pc - text.address
        if not 0 <= offset <= cut - 8 or prefix[offset:offset + 4] != original.to_bytes(4, "little"):
            raise ValueError("caller does not derive the original checked entry")
        prefix[offset:offset + 4] = word.to_bytes(4, "little")
    return image.elf_bytes([
        image.FixedSection(".text", text.address, bytes(prefix), executable=True),
        image.FixedSection(".data", data.address, data.data, writable=True),
        image.FixedSection(".packet", base, rx, executable=True),
    ], {"_start": (".text", text.address), "tohost": (".data", data.address),
        composition_packet.CHECKED_ENTRY_SYMBOL: (".packet", base)}, loads.entry)


def _compare(lines: list[str], executable: image.ExecutableImage, expected: list[str]) -> list[str]:
    run = boot.project(lines, {}, asm.DATA_BASE, image_word=executable.word, strict_trace=True)
    if (run.trace_finding is not None or run.instruction_findings or run.verdict != "SUCCESS"
            or run.htif_exit != 0 or not 0 < run.retired <= holdfast_packet_history._LIMIT):
        raise ValueError(f"invalid translated Sail run: {run.trace_finding or run.instruction_findings or run.verdict}")
    actual = trace.normalize_commit(lines)
    _match_records(actual, expected)
    return actual


def _match_records(actual: list[str], expected: list[str]) -> None:
    if actual != expected:
        mismatch = next((i for i, pair in enumerate(zip(actual, expected, strict=False)) if pair[0] != pair[1]),
                        min(len(actual), len(expected)))
        raise ValueError(f"translated packet retirement or effect differs at record {mismatch}")


def _execute(elf: bytes, simulator: Path, config: Path, expected: list[str]) -> list[str]:
    executable = image.read_fixed_loads(elf).executable_image()
    with tempfile.TemporaryDirectory(prefix="packet-placement-") as tmp:
        work = Path(tmp)
        program = work / "call.elf"
        program.write_bytes(elf)
        result = subprocess.run(
            [simulator, "--config", config, "--trace-commit", "--inst-limit", str(holdfast_packet_history._LIMIT),
             "--terminal-log", work / "call.term", program],
            cwd=work, timeout=60, capture_output=True, check=False,
        )
        if result.returncode or program.read_bytes() != elf:
            raise ValueError(f"translated Sail execution failed: {result.stderr.decode(errors='replace')[-512:]}")
        return _compare(result.stdout.decode().splitlines(), executable, expected)


def _visits(records: list[str], guard: int, size: int, base: int) -> list[int]:
    """Count retirements in the original linked order, retaining zeros for every unvisited word."""
    if (not asm.TEXT_BASE < guard < guard + size <= asm.DATA_BASE or guard % 4 or size % 4
            or base < asm.DATA_BASE):
        raise ValueError("invalid packet placement extent")
    counts = [0] * ((guard + size - asm.TEXT_BASE) // 4)
    for row in records:
        if not row.startswith("I "):
            continue
        pc = int(row.split()[1], 16)
        if base <= pc < base + size:
            pc = guard + pc - base
        elif not asm.TEXT_BASE <= pc < guard:
            raise ValueError("retired instruction outside the relocated caller and packet")
        if pc % 4:
            raise ValueError("unaligned relocated packet retirement")
        counts[(pc - asm.TEXT_BASE) // 4] += 1
    return counts


def _project(
    report: Record, logs: Mapping[str, bytes], bases: list[int], size: int, config: Path, *,
    directory: Path | None, rx: bytes | None, simulator: Path | None,
    matrix: Record | None, guard_dir: Path | None,
) -> dict[str, object]:
    producers = report["producers"]
    simulator_sha = producers["simulator"]["sha256"]
    profile_sha = producers["configuration"]["sha256"]
    if (directory is None) != (rx is None) or (directory is None) != (simulator is None):
        raise ValueError("live placement check needs original ELFs, package and simulator together")
    if (set(logs) != set(holdfast_packet_history.ALL_CASES) or report["cases"].keys() != logs.keys()
            or receipts.digest(config) != profile_sha or len(set(bases)) != len(bases) or len(bases) < 2):
        raise ValueError("packet case inventory, profile or placements differ")
    if rx is not None and (len(rx) != size or receipts.digest_bytes(rx) != holdfast_packet_history._COMPONENT):
        raise ValueError("wrong executable component for packet placements")
    if simulator is not None:
        simulator = simulator.resolve(strict=True)
        if receipts.digest(simulator) != simulator_sha:
            raise ValueError("packet simulator differs from the qualified run")
    revision = report["producer_revision"]
    storage = holdfast_handoff_census.requires_packet_storage(revision)
    if storage != (matrix is not None) or (storage and directory is not None) != (guard_dir is not None):
        raise ValueError("guard branch inventory or original ELF directory differs from the packet revision")

    def compare(name: str, case: Record, records: list[str], folder: Path | None,
                sealed: int | None = None) -> dict[str, object]:
        fingerprints = {}
        original = (holdfast_packet_entry._read_bound(folder / f"{name}.elf", case["elf_sha256"])
                    if folder is not None else None)
        stack_top = case["guard_data_authority"]["registers"]["c2"]["top"]
        for base in bases:
            if (type(base) is not int or base % 4 or base < stack_top
                    or base + size > holdfast_packet_caller._ADDRESS_LIMIT):
                raise ValueError("placement must leave the development caller and data separate")
            relocated = _translate(records, case, size, base, sealed=sealed)
            if original is not None and rx is not None and simulator is not None:
                elf = _placed(original, case, rx, base, sealed=sealed)
                relocated = _execute(elf, simulator, config, relocated)
            if storage:
                counts = _visits(relocated, case["guard_pc"], size, base)
                holdfast_packet_history._match(counts, case["retirements_by_word"], f"{name} visits at {base:#x}")
            fingerprints[hex(base)] = receipts.digest_bytes("\n".join(relocated).encode("ascii"))
        result: dict[str, object] = {"original_elf_sha256": case["elf_sha256"], "traces_sha256": fingerprints}
        if storage:
            result["retirements_by_word_sha256"] = receipts.digest_bytes(
                holdfast_packet_history._canonical(case["retirements_by_word"]))
        return result

    result: dict[str, object] = {"scope": "development-caller-translated-sail", "simulator_sha256": simulator_sha,
                                 "profile_sha256": profile_sha}
    if matrix is not None:
        predictions = holdfast_guard_branches.verified_cases(
            matrix, report["cases"]["truncated"], logs["truncated"], producers,
            holdfast_handoff_census.reviewed_sources(revision),
        )
        branches = {}
        for name, (reg, reason, stdout) in predictions.items():
            probe = matrix["cases"][name]
            records = trace.normalize_commit(stdout.decode("ascii").splitlines())
            branches[name] = compare(name, {**probe, **probe["observed"]}, records, guard_dir,
                                     reg if reason == "sealed" else None)
        result["guard_branches"] = branches
    comparisons = {}
    for name in holdfast_packet_history.ALL_CASES:
        case = report["cases"][name]
        records = holdfast_packet_history._records(report, name, case, logs[name], None)
        comparisons[name] = compare(name, case, records, directory)
    result["cases"] = comparisons
    if (receipts.digest(config) != profile_sha
            or (simulator is not None and receipts.digest(simulator) != simulator_sha)):
        raise ValueError("packet simulator or profile changed during execution")
    return result


def projection(
    report: Record, logs: Mapping[str, bytes], bases: list[int], size: int, config: Path, *,
    directory: Path | None = None, rx: bytes | None = None, simulator: Path | None = None,
    matrix: Record | None = None, guard_dir: Path | None = None,
) -> dict[str, object]:
    """Compare new Sail runs or reconstruct the expected fingerprints from the retained original runs."""
    try:
        return _project(report, logs, bases, size, config, directory=directory, rx=rx, simulator=simulator,
                        matrix=matrix, guard_dir=guard_dir)
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, dialect.AsmError) as error:
        raise composition_packet.PacketPackageError(f"packet placement replay: {error}") from error
