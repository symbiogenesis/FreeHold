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


def _entry(first: int, target: int) -> tuple[int, int, int]:
    """Split the PC-relative address between AUIPCC and the signed low immediate."""
    upper = (target - first + 2048) // 4096
    intermediate = first + upper * 4096
    if not 0 <= upper < 1 << 19:
        raise ValueError("packet entry outside caller reach")
    return (dialect.encode("auipcc", [14, upper], first),
            dialect.encode("cincoffsetimm", [14, 14, target - intermediate], first + 4), intermediate)


def _translate(records: list[str], case: Record, size: int, base: int) -> list[str]:
    """Keep all data addresses and values. Move only code PCs and tagged code pointers."""
    guard, resume = case["guard_pc"], case["resume_pc"]
    first = resume - 16
    old_high, old_low, _ = _entry(first, guard)
    high, low, intermediate = _entry(first, base)
    delta = base - guard
    site = {
        first: (old_high, high, _PCC | first, _PCC | intermediate),
        first + 4: (old_low, low, _PCC | guard, _PCC | base),
        first + 8: (dialect.encode("csealentry", [14, 14], first + 8),) * 2 + (_FORWARD | guard, _FORWARD | base),
    }
    result: list[str] = []
    visited = []
    for instruction, *effects in trace.instruction_groups(records):
        _, address, bits = instruction.split()
        pc, word = int(address, 16), int(bits, 16)
        if pc in site:
            original, word, before, after = site[pc]
            if int(bits, 16) != original or effects != [f"X 14 1 {before:016X}"]:
                raise ValueError("unexpected packet entry derivation")
            effects[0] = f"X 14 1 {after:016X}"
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


def _placed(elf: bytes, case: Record, rx: bytes, base: int) -> bytes:
    """Place the package beside the caller and writable load. Omit the original component."""
    loads = image.read_fixed_loads(elf)
    text, data = loads.segments
    guard = case["guard_pc"]
    cut = guard - asm.TEXT_BASE
    if (loads.entry != text.address or text.address != asm.TEXT_BASE or text.flags != image.PF_R | image.PF_X
            or data.address != asm.DATA_BASE or data.flags != image.PF_R | image.PF_W
            or not 0 < cut < len(text.data) or text.data[cut:] != rx):
        raise ValueError("original packet ELF loads differ from the checked component")
    first = case["resume_pc"] - 16
    offset = first - text.address
    prefix = bytearray(text.data[:cut])
    high, low, _ = _entry(first, guard)
    original = high.to_bytes(4, "little") + low.to_bytes(4, "little")
    if not 0 <= offset <= cut - 16 or prefix[offset:offset + 8] != original:
        raise ValueError("caller does not derive the original checked entry")
    high, low, _ = _entry(first, base)
    prefix[offset:offset + 8] = high.to_bytes(4, "little") + low.to_bytes(4, "little")
    return image.elf_bytes([
        image.FixedSection(".text", text.address, bytes(prefix), executable=True),
        image.FixedSection(".data", data.address, data.data, writable=True),
        image.FixedSection(".packet", base, rx, executable=True),
    ], {"_start": (".text", text.address), "tohost": (".data", data.address),
        composition_packet.CHECKED_ENTRY_SYMBOL: (".packet", base)}, loads.entry)


def _compare(lines: list[str], executable: image.ExecutableImage, expected: list[str]) -> None:
    run = boot.project(lines, {}, asm.DATA_BASE, image_word=executable.word, strict_trace=True)
    if (run.trace_finding is not None or run.instruction_findings or run.verdict != "SUCCESS"
            or run.htif_exit != 0 or not 0 < run.retired <= holdfast_packet_history._LIMIT):
        raise ValueError(f"invalid translated Sail run: {run.trace_finding or run.instruction_findings or run.verdict}")
    _match_records(trace.normalize_commit(lines), expected)


def _match_records(actual: list[str], expected: list[str]) -> None:
    if actual != expected:
        mismatch = next((i for i, pair in enumerate(zip(actual, expected, strict=False)) if pair[0] != pair[1]),
                        min(len(actual), len(expected)))
        raise ValueError(f"translated packet retirement or effect differs at record {mismatch}")


def _execute(elf: bytes, simulator: Path, config: Path, expected: list[str]) -> None:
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
        _compare(result.stdout.decode().splitlines(), executable, expected)


def _project(
    report: Record, logs: Mapping[str, bytes], bases: list[int], size: int, config: Path, *,
    directory: Path | None, rx: bytes | None, simulator: Path | None,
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
    comparisons = {}
    for name in holdfast_packet_history.ALL_CASES:
        case = report["cases"][name]
        records = holdfast_packet_history._records(report, name, case, logs[name], None)
        fingerprints = {}
        original = (holdfast_packet_entry._read_bound(directory / f"{name}.elf", case["elf_sha256"])
                    if directory is not None else None)
        stack_top = case["guard_data_authority"]["registers"]["c2"]["top"]
        for base in bases:
            if (type(base) is not int or base % 4 or base < stack_top
                    or base + size > holdfast_packet_caller._ADDRESS_LIMIT):
                raise ValueError("placement must leave the development caller and data separate")
            expected = _translate(records, case, size, base)
            if original is not None and rx is not None and simulator is not None:
                _execute(_placed(original, case, rx, base), simulator, config, expected)
            fingerprints[hex(base)] = receipts.digest_bytes("\n".join(expected).encode("ascii"))
        comparisons[name] = {"original_elf_sha256": case["elf_sha256"], "traces_sha256": fingerprints}
    if (receipts.digest(config) != profile_sha
            or (simulator is not None and receipts.digest(simulator) != simulator_sha)):
        raise ValueError("packet simulator or profile changed during execution")
    return {"scope": "development-caller-translated-sail", "simulator_sha256": simulator_sha,
            "profile_sha256": profile_sha, "cases": comparisons}


def projection(
    report: Record, logs: Mapping[str, bytes], bases: list[int], size: int, config: Path, *,
    directory: Path | None = None, rx: bytes | None = None, simulator: Path | None = None,
) -> dict[str, object]:
    """Compare new Sail runs or reconstruct the expected fingerprints from the retained original runs."""
    try:
        return _project(report, logs, bases, size, config, directory=directory, rx=rx, simulator=simulator)
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, dialect.AsmError) as error:
        raise composition_packet.PacketPackageError(f"packet placement replay: {error}") from error
