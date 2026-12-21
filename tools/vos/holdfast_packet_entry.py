# SPDX-License-Identifier: Apache-2.0
"""Read finite HoldFast packet entry observations, with optional exact development ELF binding."""

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any, cast

from vos import (
    boot,
    composition_packet,
    dialect,
    holdfast_handoff_census,
    holdfast_packet_caller,
    image,
    package_artifacts,
    trace,
)
from vos.corpus import find_root
from vos.jsonutil import unique_object

_SCOPE = "compiled-development-protected-packet-entry"
_PACKET_BOUND_CHECK = "__holdfast_packet_descriptor_bound_check"
_PACKET_DESCRIPTOR_BYTES = 40
_OUTCOMES = {"short": "FramingShort", "overlap": "FramingShort", "truncated": "descriptor-refused"}
_ENTRIES = {
    "__holdfast_packet_checked_entry": "guard",
    "__holdfast_packet_raw_entry": "body",
    "__holdfast_packet_entry_refused": "refusal",
    "__holdfast_packet_caller_resume": "resume",
}
_SHA256 = re.compile(r"[a-f0-9]{64}")
_REVISION = re.compile(r"[a-f0-9]{40}")
_CURSOR_MASK = (1 << 36) - 1
# Both protected framing refusals return an invalid view over the same eight-byte destination.
# Match every scalar store in the [call layout](../../interfaces/holdfast-packet-call.json).
_FRAMING_SHORT = [
    (0, 4, 0), (4, 4, 1), (8, 8, 0), (16, 8, 64), (24, 8, 64), (32, 8, 8),
    (40, 4, 0), (44, 4, 0), (48, 4, 0),
]
# These retained reports predate independent compiler log retention. Keep their
# original replay scope; an unknown revision cannot opt out of the new check.
_PRE_COMPILER_LOG_REVISIONS = frozenset({
    "94a5d8832267a9db640c1b575ca7a3315ab74b15",
    "3969cf3d1df68c61657c6f57594b3d001b968030",
    "72816185b77746ce789660e8e30a172abdb9dcce",
    "3476540ad1f9ecd85de367dc329e21ab4ba3855c",
    "483efb37d91e34b2d7c86cb037a5cdc24e1546e1",
    "6e00873d5fe0a85ffd954e099cc71fa6cfb75660",
    "faab8f01a17d0b474c9eddab08dec7a315848cd9",
    "6d4c8a208438190dce280a128f95852cbd9e51b1",
    "8cb76e0c6328f3eed1d7ce79494fdd262656a201",
})


def _object(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError(f"{label}: expected a JSON object")
    return cast(dict[str, object], value)


def _address(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= _CURSOR_MASK or value % 4:
        raise ValueError(f"{label}: expected an aligned physical address")
    return value


def _read_bound(path: Path, expected: object) -> bytes:
    if not isinstance(expected, str) or _SHA256.fullmatch(expected) is None:
        raise ValueError(f"{path.name}: missing or malformed SHA-256")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"{path.name}: SHA-256 mismatch")
    return raw


def _producer_path(value: object, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label}: missing producer path")
    path = PurePosixPath(value)
    if not path.is_absolute() or value.startswith("//") or ".." in path.parts or str(path) != value:
        raise ValueError(f"{label}: expected a canonical absolute producer path")
    return path


def verify_compiler_process_logs(
    record: Mapping[str, object], read_log: Callable[[str], bytes],
) -> dict[str, bytes]:
    """Check the ordered compiler processes and their retained streams, not an execution verdict.

    The caller binds the report to the expected producer revision and digest.
    Only fixed local member names are passed to the reader: recorded producer
    paths describe the historical process and are never used to open files.
    """
    revision = record.get("producer_revision")
    if not isinstance(revision, str) or _REVISION.fullmatch(revision) is None:
        raise ValueError("malformed compiler process producer revision")
    if revision in _PRE_COMPILER_LOG_REVISIONS:
        return {}
    directory = _producer_path(record.get("directory"), "protected report directory")
    compiler_dir = directory / "compiler"
    producers = _object(record.get("producers"), "protected report producers")
    ccomp = _object(producers.get("ccomp"), "protected report compiler")
    compiler = str(_producer_path(ccomp.get("path"), "protected report compiler"))
    compiler_sha = ccomp.get("sha256")
    if not isinstance(compiler_sha, str) or _SHA256.fullmatch(compiler_sha) is None:
        raise ValueError("protected report compiler SHA-256 is malformed")
    stages = (
        ("preprocess", directory, ["-E", "packet_component.c", "-o", str(compiler_dir / "packet_component.i")]),
        ("compile", compiler_dir, ["-S", "packet_component.i", "-o", "packet_component.s"]),
    )
    processes = record.get("compiler_processes")
    if not isinstance(processes, list) or len(processes) != len(stages):
        raise ValueError("protected-entry compiler process coverage is incomplete")
    logs: dict[str, bytes] = {}
    for raw_process, (stage, cwd, args) in zip(processes, stages, strict=True):
        process = _object(raw_process, f"protected-entry {stage} process")
        name = f"packet_component.{stage}.log"
        if (process.get("command") != [compiler, "-fverifiedos-typed", "-dclight", *args]
                or process.get("cwd") != str(cwd) or process.get("log") != str(compiler_dir / name)
                or type(process.get("returncode")) is not int or process["returncode"] != 0):
            raise ValueError(f"protected-entry {stage} compiler process subject or verdict changed")
        raw = read_log(name)
        if hashlib.sha256(raw).hexdigest() != process.get("log_sha256"):
            raise ValueError(f"protected-entry {stage} compiler log SHA-256 mismatch")
        stdout_bytes, stderr_bytes = process.get("stdout_bytes"), process.get("stderr_bytes")
        if (type(stdout_bytes) is not int or type(stderr_bytes) is not int
                or stdout_bytes < 0 or stderr_bytes < 0 or stdout_bytes + stderr_bytes != len(raw)):
            raise ValueError(f"protected-entry {stage} compiler process stream lengths are malformed")
        if (hashlib.sha256(raw[:stdout_bytes]).hexdigest() != process.get("stdout_sha256")
                or hashlib.sha256(raw[stdout_bytes:]).hexdigest() != process.get("stderr_sha256")):
            raise ValueError(f"protected-entry {stage} compiler process stream SHA-256 mismatch")
        logs[name] = raw
    return logs


def _observe_result(
    lines: list[str], addresses: dict[str, int],
    symbols: dict[str, object], result: int, outcome: str, packet_length: int,
) -> None:
    """Check the retired guard path and read the caller-visible status from fresh effects."""
    entries = {pc: role for role, pc in addresses.items()}
    state = "caller"
    result_cap: int | None = None
    refusal_result: int | None = None
    stores: list[tuple[int, int, int]] = []
    packet_length_insn = dialect.encode("cgetlen", [5, 13], 0)
    guard_path: list[int] = []
    guard_words: dict[int, int] = {}
    length_reads: list[tuple[int, int]] = []
    pc = 0
    word = 0
    for record in trace.iter_commit(lines):
        parts = record.split()
        kind = parts[0]
        if kind == "I":
            pc, word = int(parts[1], 16), int(parts[2], 16)
            label = entries.get(pc)
            if label == "guard" and result_cap != result:
                raise ValueError("result address differs from the tagged ABI result argument")
            if label is not None:
                state = label
            if state in ("guard", "refusal"):
                guard_path.append(pc)
                guard_words[pc] = word
        elif kind == "X" and parts[1] == "11":
            result_cap = int(parts[3], 16) & _CURSOR_MASK if parts[2] == "1" else None
        elif (kind == "X" and parts[1] == "5" and parts[2] == "0"
              and state == "guard" and word == packet_length_insn):
            length_reads.append((pc, int(parts[3], 16)))
        elif kind == "X" and parts[1] == "10" and state == "refusal":
            refusal_result = int(parts[3], 16) if parts[2] == "0" else None
        elif kind in ("R", "W") and state in ("guard", "refusal"):
            raise ValueError("guard or refusal path has a memory effect")
        elif kind in ("R", "W") and state == "body":
            address, width = int(parts[1], 16), int(parts[2])
            if address < result + 56 and address + width > result:
                if kind != "W" or parts[3] != "0" or len(parts[4]) != width * 2:
                    raise ValueError("unexpected access to the framing result")
                stores.append((address - result, width, int(parts[4], 16)))
    if len(length_reads) != 1 or length_reads[0][1] != packet_length:
        raise ValueError("guard did not read the expected packet capability length")
    guard, refusal, body = (addresses[role] for role in ("guard", "refusal", "body"))
    compare = length_reads[0][0] + 4
    branch = compare + 4
    if (not guard <= compare < branch < refusal or refusal - branch >= 4096
            or (_PACKET_BOUND_CHECK in symbols and symbols[_PACKET_BOUND_CHECK] != branch)):
        raise ValueError("guard does not compare the packet length at the bound-refusal branch")
    if outcome == "descriptor-refused":
        if guard_path[-2:] != [refusal, refusal + 4]:
            raise ValueError("incomplete or unexpected retired guard path")
        del guard_path[-2:]
        expected = range(guard, branch + 4, 4)
    else:
        expected = range(guard, refusal, 4)
    if len(guard_path) != len(expected) or any(pc != wanted for pc, wanted in zip(guard_path, expected, strict=True)):
        raise ValueError("incomplete or unexpected retired guard path")
    if (guard_words.get(compare) != dialect.encode("addiw", [7, 0, _PACKET_DESCRIPTOR_BYTES], compare)
            or guard_words.get(branch) != dialect.encode("bne", [5, 7, refusal], branch)):
        raise ValueError("guard does not compare the packet length at the bound-refusal branch")
    if outcome == "descriptor-refused":
        if (guard_words.get(refusal) != dialect.encode("addiw", [10, 0, 1], refusal)
                or guard_words.get(refusal + 4) != dialect.encode("cjalr", [0, 1, 0], refusal + 4)
                or refusal_result != 1):
            raise ValueError("guard refusal did not return the descriptor-refused status")
    elif guard_words.get(refusal - 4) != dialect.encode("cjal", [0, body], refusal - 4):
        raise ValueError("guard does not transfer to the raw validator")
    if outcome == "FramingShort" and stores != _FRAMING_SHORT:
        raise ValueError("raw validator did not store a fresh FramingShort result")


def _coordinates(name: str, case: dict[str, object]) -> tuple[dict[str, object], dict[str, int], int, int]:
    symbols = _object(case.get("symbols"), f"{name}.symbols")
    addresses = {role: _address(symbols.get(symbol), symbol) for symbol, role in _ENTRIES.items()}
    if len(set(addresses.values())) != len(addresses):
        raise ValueError(f"{name}: entry labels must have distinct addresses")
    tohost = _address(symbols.get("tohost"), "tohost")
    result = _address(case.get("result_address"), f"{name}.result_address")
    if tohost % 8:
        raise ValueError(f"{name}: unaligned tohost word")
    return symbols, addresses, tohost, result


def _replay_case(directory: Path, name: str, case: dict[str, object],
                 layout: dict[str, Any] | None) -> dict[str, object]:
    symbols, addresses, tohost, result = _coordinates(name, case)
    _read_bound(directory / f"{name}.s", case.get("assembly_sha256"))
    elf_bytes = _read_bound(directory / f"{name}.elf", case.get("elf_sha256"))
    elf = image.read_fixed_loads(elf_bytes)
    sections, _, elf_symbols = package_artifacts._elf_symbols(elf_bytes)
    required_symbols = (*_ENTRIES, "tohost")
    if _PACKET_BOUND_CHECK in symbols:
        required_symbols += (_PACKET_BOUND_CHECK,)
    for symbol in required_symbols:
        matches = [value for label, _, section, value in elf_symbols
                   if label == symbol.encode() and 0 < section < len(sections)]
        if matches != [symbols[symbol]]:
            raise ValueError(f"{name}: {symbol} differs from its unique defined ELF symbol")
    if not any(load.flags & image.PF_W and load.address <= tohost
                             and tohost + 8 <= load.address + len(load.data) for load in elf.segments):
        raise ValueError(f"{name}: tohost is outside a writable ELF word")
    executable = image.ExecutableImage(tuple(
        (load.address, load.data) for load in elf.segments if load.flags & image.PF_X
    ))
    if any(executable.word(pc) is None for pc in addresses.values()):
        raise ValueError(f"{name}: entry label is outside executable ELF text")
    lines = _read_bound(directory / f"{name}.sail.log", case.get("log_sha256")).decode("utf-8").splitlines()
    projection = boot.project(lines, {pc: role for role, pc in addresses.items()}, tohost,
                              image_word=executable.word, strict_trace=True)
    first = next(trace.iter_commit(lines), "").split()
    trace_finding = projection.trace_finding
    if trace_finding is not None or projection.instruction_findings or first[:2] != ["I", f"{elf.entry:016X}"]:
        detail = trace_finding if trace_finding is not None else projection.instruction_findings or "wrong first retired PC"
        raise ValueError(f"{name}: invalid image-bound trace: {detail}")
    observations = _observe_case(name, case, lines, symbols, addresses, result, projection)
    if layout is not None:
        holdfast_packet_caller.observe(lines, name, symbols, result, layout)
    return observations


def _observe_case(name: str, case: dict[str, object], lines: list[str], symbols: dict[str, object],
                  addresses: dict[str, int], result: int, projection: boot.Projection) -> dict[str, object]:
    if projection.htif_exit != 0 or boot.verdict_code(projection.verdict) != 0 or "TRAP" in projection.events:
        raise ValueError(f"{name}: trace must complete with matching HTIF and simulator success")
    if projection.trace_digest != case.get("normalized_trace_digest"):
        raise ValueError(f"{name}: normalized trace digest disagrees with the report")
    outcome = _OUTCOMES[name]
    selected = "refusal" if outcome == "descriptor-refused" else "body"
    path = [event.removeprefix("ENTER ") for event in projection.events if event.startswith("ENTER ")]
    if path != ["guard", selected, "resume"]:
        raise ValueError(f"{name}: unexpected entry path {path!r}")
    for role, address in addresses.items():
        if case.get(f"{role}_pc") != (address if role in path else None):
            raise ValueError(f"{name}: report disagrees with observed {role} PC")
    if case.get("outcome") != outcome or type(case.get("guard_memory_events")) is not int or case["guard_memory_events"] != 0:
        raise ValueError(f"{name}: report disagrees with the expected entry result")
    packet_length = 32 if name == "truncated" else _PACKET_DESCRIPTOR_BYTES
    if case.get("packet_capability_length") != packet_length:
        raise ValueError(f"{name}: report disagrees with the expected packet capability length")
    _observe_result(lines, addresses, symbols, result, outcome, packet_length)
    return {"outcome": outcome, "packet_capability_length": packet_length, "retired": projection.retired,
            "trace_digest": projection.trace_digest}


def observe_retained_case(name: str, case: dict[str, object], raw: bytes) -> dict[str, object]:
    """Check report-bound trace observations without establishing ELF or symbol identity."""
    symbols, addresses, tohost, result = _coordinates(name, case)
    if hashlib.sha256(raw).hexdigest() != case.get("log_sha256"):
        raise ValueError(f"{name}: retained trace SHA-256 mismatch")
    lines = raw.decode("utf-8").splitlines()
    projection = boot.project(lines, {pc: role for role, pc in addresses.items()}, tohost, strict_trace=True)
    if projection.trace_finding is not None:
        raise ValueError(f"{name}: invalid retained trace: {projection.trace_finding}")
    return _observe_case(name, case, lines, symbols, addresses, result, projection)


def replay(report: Path, expected_sha256: str, producer_revision: str, *,
           call_layout: bytes | None = None) -> dict[str, object]:
    """Verify a selected development report and replay all three exact image observations."""
    raw = _read_bound(report, expected_sha256)
    record = _object(json.loads(raw, object_pairs_hook=unique_object), "report")
    if record.get("scope") != _SCOPE:
        raise ValueError("expected a compiled development packet entry report")
    if _REVISION.fullmatch(producer_revision) is None or record.get("producer_revision") != producer_revision:
        raise ValueError("packet entry report disagrees with expected HoldFast revision")
    for name, field in (("packet_component.c", "component_sha256"),
                        ("compiler/packet_component.i", "preprocessed_sha256"),
                        ("compiler/packet_component.s", "component_assembly_sha256")):
        _read_bound(report.parent / name, record.get(field))
    verify_compiler_process_logs(record, lambda name: (report.parent / "compiler" / name).read_bytes())
    cases = _object(record.get("cases"), "cases")
    if cases.keys() != _OUTCOMES.keys():
        raise ValueError("packet entry report requires short, overlap and truncated cases")
    layout = None
    if call_layout is None and holdfast_handoff_census.requires_rejections(producer_revision):
        call_layout = (find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes()
    if call_layout is not None:
        composition_packet._call_layout_digest(call_layout)
        layout = json.loads(call_layout, object_pairs_hook=unique_object)
    return {
        "scope": _SCOPE,
        "producer_revision": producer_revision,
        "report_sha256": expected_sha256,
        "cases": {name: _replay_case(report.parent, name, _object(cases[name], name), layout) for name in _OUTCOMES},
    }
