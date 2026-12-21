# SPDX-License-Identifier: Apache-2.0
"""Controls for the independent reader of HoldFast's packet entry replay."""

import gzip
import hashlib
import json
import tempfile
from copy import deepcopy
from pathlib import Path
from typing import Any

from tests.harness import Case, ensure
from vos import (
    composition_packet,
    dialect,
    holdfast_handoff_census,
    holdfast_packet_caller,
    holdfast_packet_entry,
    image,
    trace,
)
from vos.retained_evidence import read_record

# The synthetic ELF exercises the guard in isolation, before mandatory caller replay.
_REVISION = holdfast_handoff_census.HEADER_REVISION
_BASE = 0x80000000
_TOHOST = _BASE + 0x1000
_RESULT = _TOHOST + 8
_NOP = 0x13
_GUARD = _BASE + 4
_LENGTH_READ = _GUARD + 4
_BOUND_CHECK = _LENGTH_READ + 8
_REFUSAL = _BOUND_CHECK + 8
_BODY = _REFUSAL + 8
_RESULT_FIELDS = ((0, 4, 0), (4, 4, 1), (8, 8, 0), (16, 8, 64), (24, 8, 64), (32, 8, 8),
                  (40, 4, 0), (44, 4, 0), (48, 4, 0))
_RESUME = _BODY + 4 * len(_RESULT_FIELDS)
_SYMBOLS = {
    "__holdfast_packet_checked_entry": (".text", _GUARD),
    "__holdfast_packet_descriptor_bound_check": (".text", _BOUND_CHECK),
    "__holdfast_packet_raw_entry": (".text", _BODY),
    "__holdfast_packet_entry_refused": (".text", _REFUSAL),
    "__holdfast_packet_caller_resume": (".text", _RESUME),
    "tohost": (".data", _TOHOST),
}
_WORDS = {
    _BASE: _NOP,
    _GUARD: _NOP,
    _LENGTH_READ: dialect.encode("cgetlen", [5, 13], _LENGTH_READ),
    _LENGTH_READ + 4: dialect.encode("addiw", [7, 0, 40], _LENGTH_READ + 4),
    _BOUND_CHECK: dialect.encode("bne", [5, 7, _REFUSAL], _BOUND_CHECK),
    _REFUSAL - 4: dialect.encode("cjal", [0, _BODY], _REFUSAL - 4),
    _REFUSAL: dialect.encode("addiw", [10, 0, 1], _REFUSAL),
    _REFUSAL + 4: dialect.encode("cjalr", [0, 1, 0], _REFUSAL + 4),
    **{_BODY + 4 * i: dialect.encode("sw" if width == 4 else "sd", [5, offset, 11], 0)
       for i, (offset, width, _) in enumerate(_RESULT_FIELDS)},
    _RESUME: _NOP,
}


def _write(path: Path, data: bytes) -> str:
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _trace(length: int, *, guard_read: bool = False, omitted: int | None = None) -> list[str]:
    steps = [
        (_BASE, [f"X 11 1 {_RESULT:016X}"]),
        (_GUARD, [f"R {_RESULT:016X} 4 0 00000000"] if guard_read else []),
        (_LENGTH_READ, [f"X 5 0 {length:016X}"]),
        (_LENGTH_READ + 4, ["X 7 0 0000000000000028"]),
        (_BOUND_CHECK, []),
    ]
    if length == 32:
        steps.extend([(_REFUSAL, ["X 10 0 0000000000000001"]), (_REFUSAL + 4, [])])
    else:
        steps.append((_REFUSAL - 4, []))
        for i, (offset, width, value) in enumerate(_RESULT_FIELDS):
            steps.append((_BODY + 4 * i, [f"W {_RESULT + offset:016X} {width} 0 {value:0{2 * width}X}"]))
    steps.append((_RESUME, [f"W {_TOHOST:016X} 8 0 0000000000000001"]))
    result: list[str] = []
    for order, (pc, effects) in enumerate(step for step in steps if step[0] != omitted):
        result.extend([f"I {order} {pc:016X} {_WORDS[pc]:08X}", *effects])
    return [*result, "SUCCESS"]


def _record(directory: Path) -> dict[str, Any]:
    elf = image.elf_bytes([
        image.FixedSection(".text", _BASE, b"".join(word.to_bytes(4, "little") for word in _WORDS.values()),
                           executable=True),
        image.FixedSection(".data", _TOHOST, bytes(16), writable=True),
    ], _SYMBOLS, _BASE)
    (directory / "compiler").mkdir()
    record: dict[str, Any] = {"scope": "compiled-development-protected-packet-entry", "producer_revision": _REVISION}
    for path, field in (("packet_component.c", "component_sha256"),
                        ("compiler/packet_component.i", "preprocessed_sha256"),
                        ("compiler/packet_component.s", "component_assembly_sha256")):
        record[field] = _write(directory / path, path.encode())
    producer, compiler = "/producer/protected-entry", "/producer/bin/ccomp"
    record["directory"] = producer
    record["producers"] = {"ccomp": {"path": compiler, "sha256": "b" * 64}}
    processes = []
    for stage, cwd, args in (
        ("preprocess", producer, ["-E", "packet_component.c", "-o", f"{producer}/compiler/packet_component.i"]),
        ("compile", f"{producer}/compiler", ["-S", "packet_component.i", "-o", "packet_component.s"]),
    ):
        name = f"packet_component.{stage}.log"
        stdout, stderr = f"{stage} output\n".encode(), b"diagnostic\n"
        processes.append({
            "command": [compiler, "-fverifiedos-typed", "-dclight", *args], "cwd": cwd,
            "log": f"{producer}/compiler/{name}", "returncode": 0,
            "log_sha256": _write(directory / "compiler" / name, stdout + stderr),
            "stdout_bytes": len(stdout), "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
            "stderr_bytes": len(stderr), "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
        })
    record["compiler_processes"] = processes
    cases = {}
    for name, length in (("short", 40), ("overlap", 40), ("truncated", 32)):
        truncated = name == "truncated"
        lines = _trace(length)
        cases[name] = {
            "symbols": {symbol: pc for symbol, (_, pc) in _SYMBOLS.items()},
            "guard_pc": _GUARD,
            "body_pc": None if truncated else _BODY,
            "refusal_pc": _REFUSAL if truncated else None,
            "resume_pc": _RESUME,
            "result_address": _RESULT,
            "outcome": "descriptor-refused" if truncated else "FramingShort",
            "packet_capability_length": length,
            "guard_memory_events": 0,
            "assembly_sha256": _write(directory / f"{name}.s", b"fixture"),
            "elf_sha256": _write(directory / f"{name}.elf", elf),
            "log_sha256": _write(directory / f"{name}.sail.log", "\n".join(lines).encode()),
            "normalized_trace_digest": trace.commit_digest(lines).short_digest(),
        }
    return {**record, "cases": cases}


def _fixture_replays() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-packet-entry-") as tmp:
        path = Path(tmp) / "report.json"
        record = _record(path.parent)
        result = holdfast_packet_entry.replay(path, _write(path, json.dumps(record).encode()), _REVISION)
        ensure(result["cases"] == {
            name: {"outcome": case["outcome"], "packet_capability_length": case["packet_capability_length"],
                   "retired": 8 if name == "truncated" else 7 + len(_RESULT_FIELDS),
                   "trace_digest": case["normalized_trace_digest"]}
            for name, case in record["cases"].items()
        }, "unexpected development replay verdict")
        result_cases = result["cases"]
        if not isinstance(result_cases, dict):
            raise TypeError("expected case observations")
        for name, case in record["cases"].items():
            retained = holdfast_packet_entry.observe_retained_case(
                name, case, (path.parent / f"{name}.sail.log").read_bytes())
            ensure(retained == result_cases[name], "retained trace disagrees with native observations")


def _altered_trace_refuses(name: str, lines: list[str], expected: str) -> None:
    with tempfile.TemporaryDirectory(prefix="vos-packet-entry-altered-") as tmp:
        path = Path(tmp) / "report.json"
        record = _record(path.parent)
        case = record["cases"][name]
        case["log_sha256"] = _write(path.parent / f"{name}.sail.log", "\n".join(lines).encode())
        case["normalized_trace_digest"] = trace.commit_digest(lines).short_digest()
        digest = _write(path, json.dumps(record).encode())
        try:
            holdfast_packet_entry.replay(path, digest, _REVISION)
        except ValueError as exc:
            ensure(expected in str(exc), f"unexpected refusal: {exc}")
        else:
            raise AssertionError("recomputed digests allowed an altered guard trace")


def _guard_read_refuses() -> None:
    _altered_trace_refuses("truncated", _trace(32, guard_read=True), "guard or refusal path has a memory effect")


def _framing_result_refusals() -> None:
    lines = _trace(40)
    for offset, width, _ in _RESULT_FIELDS[2:]:
        index = next(i for i, line in enumerate(lines) if line.startswith(f"W {_RESULT + offset:016X} "))
        changed = lines.copy()
        changed[index] = changed[index][:-1] + "1"
        _altered_trace_refuses("overlap", changed, "fresh FramingShort")
        _altered_trace_refuses("short", lines[:index] + lines[index + 1:], "fresh FramingShort")
        tagged = lines.copy()
        tagged[index] = tagged[index].replace(f" {width} 0 ", f" {width} 1 ")
        _altered_trace_refuses("short", tagged, "access to the framing result")


def _guard_path_omissions_refuse() -> None:
    for name, length, omitted in (("truncated", 32, _BOUND_CHECK), ("truncated", 32, _REFUSAL + 4),
                                  ("short", 40, _REFUSAL - 4)):
        _altered_trace_refuses(name, _trace(length, omitted=omitted), "incomplete or unexpected retired guard path")


def _retained_trace_refusals() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-packet-entry-retained-") as tmp:
        directory = Path(tmp)
        record = _record(directory)
        case = record["cases"]["short"]
        valid = (directory / "short.sail.log").read_bytes()

        def refuses(candidate: dict[str, Any], raw: bytes, expected: str) -> None:
            try:
                holdfast_packet_entry.observe_retained_case("short", candidate, raw)
            except ValueError as exc:
                ensure(expected in str(exc), f"unexpected retained refusal: {exc}")
            else:
                raise AssertionError(f"retained trace did not refuse {expected}")

        refuses(case, valid + b"\n", "SHA-256 mismatch")
        refuses({**case, "normalized_trace_digest": "0" * 16}, valid, "normalized trace digest")
        refuses({**case, "outcome": "different"}, valid, "expected entry result")
        missing_verdict = valid.removesuffix(b"SUCCESS")
        refuses({**case, "log_sha256": hashlib.sha256(missing_verdict).hexdigest()},
                missing_verdict, "matching HTIF and simulator success")
        incomplete = _trace(40, omitted=_REFUSAL - 4)
        raw = "\n".join(incomplete).encode()
        refuses({**case, "log_sha256": hashlib.sha256(raw).hexdigest(),
                 "normalized_trace_digest": trace.commit_digest(incomplete).short_digest()},
                raw, "incomplete or unexpected retired guard path")


def _compiler_process_logs_refusals() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-packet-entry-compiler-") as tmp:
        path = Path(tmp) / "report.json"
        record = _record(path.parent)
        logs = holdfast_packet_entry.verify_compiler_process_logs(
            record, lambda name: (path.parent / "compiler" / name).read_bytes(),
        )
        ensure(set(logs) == {"packet_component.preprocess.log", "packet_component.compile.log"},
               "compiler log retention must cover both processes")

        def refuses(candidate: dict[str, Any], expected: str) -> None:
            try:
                holdfast_packet_entry.replay(path, _write(path, json.dumps(candidate).encode()), _REVISION)
            except (ValueError, OSError) as exc:
                ensure(expected in str(exc), f"unexpected compiler process refusal: {exc}")
            else:
                raise AssertionError(f"compiler replay accepted without {expected}")

        for mutate, expected in (
            (lambda doc: doc.pop("compiler_processes"), "process coverage is incomplete"),
            (lambda doc: doc["compiler_processes"].reverse(), "process subject or verdict changed"),
            (lambda doc: doc["compiler_processes"][0]["command"].__setitem__(0, "/ambient/ccomp"),
             "process subject or verdict changed"),
            (lambda doc: doc["compiler_processes"][0].__setitem__("cwd", "/other"), "process subject or verdict changed"),
            (lambda doc: doc["compiler_processes"][1].__setitem__("log", "/other.log"), "process subject or verdict changed"),
            (lambda doc: doc["compiler_processes"][1].__setitem__("returncode", False), "process subject or verdict changed"),
            (lambda doc: doc["compiler_processes"][0].__setitem__("stdout_bytes", True), "stream lengths are malformed"),
            (lambda doc: doc["compiler_processes"][0].__setitem__("stderr_sha256", "0" * 64),
             "stream SHA-256 mismatch"),
        ):
            candidate = deepcopy(record)
            mutate(candidate)
            refuses(candidate, expected)

        name = "packet_component.compile.log"
        log_path = path.parent / "compiler" / name
        candidate = deepcopy(record)
        changed_log = bytes(len(logs[name]))
        candidate["compiler_processes"][1]["log_sha256"] = _write(log_path, changed_log)
        refuses(record, "compiler log SHA-256 mismatch")
        refuses(candidate, "process stream SHA-256 mismatch")
        log_path.unlink()
        refuses(record, name)


def _caller_trace_controls() -> None:
    root = Path(__file__).resolve().parents[2]
    bundle = root / "docs/implementation/retained-evidence/holdfast-q25ba-7281618-20261205"
    layout = json.loads((root / composition_packet.CALL_LAYOUT_REL).read_bytes())
    cases = json.loads(read_record(bundle / "protected-entry-report.json"))["cases"]
    for name, case in cases.items():
        lines = gzip.decompress((bundle / f"{name}.sail.log.gz").read_bytes()).decode().splitlines()
        observation = holdfast_packet_caller.observe(lines, name, case["symbols"], case["result_address"], layout)
        ensure(observation["packet_span"] == ({"arena_offset": 68, "bytes": 8} if name == "overlap"
                                              else {"arena_offset": 128, "bytes": 3}), name)
        effects = observation["call_effects"]
        stack = observation["stack"]
        ensure(stack["peak_bytes"] == (0 if name == "truncated" else 112)
               and stack["calls"] == {"short": 3, "overlap": 4, "truncated": 0}[name]
               and stack["available_bytes"] == 16384 - 320, "incorrect packet frame use")
        if name == "truncated":
            ensure(not any(effects.values()), "descriptor refusal must be memory-free")
        else:
            ensure(effects["descriptor_reads"] >= 2 and effects["caller_status_reads"] == 2
                   and effects["result_stores"] == len(layout["result_fields"]) + len(layout["descriptor_fields"]),
                   "FramingShort result, descriptor or caller effect missing")

    def refuses(lines: list[str], expected: str) -> None:
        case = cases["short"]
        try:
            holdfast_packet_caller.observe(lines, "short", case["symbols"], case["result_address"], layout)
        except ValueError as exc:
            ensure(expected in str(exc), f"unexpected caller refusal: {exc}")
        else:
            raise AssertionError(f"caller trace accepted without {expected}")

    lines = gzip.decompress((bundle / "short.sail.log.gz").read_bytes()).decode().splitlines()
    case = cases["short"]
    observation = holdfast_packet_caller.observe(lines, "short", case["symbols"], case["result_address"], layout)
    bases = observation["object_bases"]
    write_permission = bases["packet_descriptor"] + layout["descriptor_fields"]["write_permission"]["offset"]
    store = f"W {write_permission:016X} 4 0 00000001"
    refuses([line for line in lines if line != store], "lacks a fresh scalar value")
    refuses([store[:-1] + "0" if line == store else line for line in lines], "does not represent")
    seal = dialect.encode("csealentry", [14, 14], case["resume_pc"] - 8)
    refuses([line.replace(f" {seal:08X}", f" {_NOP:08X}") for line in lines], "seal and call")
    mask = dialect.encode("candperm", [13, 13, 5], 0)
    refuses([line.replace(f" {mask:08X}", f" {_NOP:08X}") for line in lines], "derivation differs")
    guard = case["guard_pc"]

    def changed_effect(pc: int, bit: int) -> list[str]:
        changed = lines.copy()
        index = next(i for i, line in enumerate(lines) if f" {pc:016X} " in line and line.startswith("I "))
        target, bits = lines[index + 1].rsplit(" ", 1)
        ensure(target.startswith("X "), f"missing control register write at {pc:#x}")
        changed[index + 1] = f"{target} {int(bits, 16) ^ (1 << bit):016X}"
        return changed

    # Keep the low 36 cursor bits intact while changing bounds, rights or the sentry type.
    for bit in (36, 42, 50, 55, 59):
        refuses(changed_effect(case["resume_pc"] - 20, bit), "derivation differs")
    for offset in (4, 8, 12):
        refuses(changed_effect(case["resume_pc"] - offset, 55), "seal and call")
    for offset in (0, 8, 16, 20, 36, 48):
        refuses(changed_effect(guard + offset, 0), "guard word or effect")
    guard_tag = dialect.encode("cgettag", [5, 10], guard)
    refuses([line.replace(f" {guard_tag:08X}", f" {_NOP:08X}") for line in lines], "guard word or effect")
    raw = case["body_pc"]
    refuses([f"I 0 {raw:016X} {_NOP:08X}", *lines], "did not reach the checked entry")

    def alter_stack_event(prefix: str, reason: str) -> None:
        index = next(i for i, line in enumerate(lines) if line.startswith(prefix))
        changed = lines.copy()
        changed[index] = changed[index].replace(" 8 1 ", " 8 0 ")
        refuses(changed, reason)
        changed[index] = f"{lines[index][:-16]}{int(lines[index][-16:], 16) ^ 8:016X}"
        refuses(changed, reason)

    # Change the inner frame, leaving the eventual caller link and status untouched.
    for address in (0x8000BF50, 0x8000BF58):
        alter_stack_event(f"W {address:016X} ", "link save differs")
        alter_stack_event(f"R {address:016X} ", "link restore differs")
    alter_stack_event("W 000000008000BF78 ", "argument spill differs")
    alter_stack_event("R 000000008000BF78 ", "argument spill differs")
    refuses([line for line in lines if not line.startswith("W 000000008000BF78 ")], "argument spill differs")

    def insert_after_entry(effect: str) -> list[str]:
        index = next(i for i, line in enumerate(lines) if line.startswith("I ") and f" {raw:016X} " in line)
        return [*lines[:index + 1], effect, *lines[index + 1:]]

    refuses(insert_after_entry(f"R {bases['arena']:016X} 1 0 00"), "initialized descriptor")
    refuses(insert_after_entry(f"W {bases['arena']:016X} 1 0 00"), "expected result fields")
    refuses(insert_after_entry(store), "expected result fields")
    length_offset = layout["descriptor_fields"]["length"]["offset"]
    length_read = f"R {bases['packet_descriptor'] + length_offset:016X} 8 0 0000000000000003"
    refuses([length_read[:-1] + "4" if line == length_read else line for line in lines], "initialized descriptor")
    view = bases["result"] + layout["returned_view_descriptor_offset"]
    for field in ("tag", "read_permission", "write_permission"):
        address = view + layout["descriptor_fields"][field]["offset"]
        write = f"W {address:016X} 4 0 00000000"
        refuses([write[:-1] + "1" if line == write else line for line in lines], "expected result fields")
    read = f"R {bases['result']:016X} 4 0 00000000"
    refuses([line for line in lines if line != read], "incomplete packet refusal effects")
    resume = next(i for i, line in enumerate(lines) if line.startswith("I ") and f" {case['resume_pc']:016X} " in line)
    refuses([*lines[:resume - 1], f"X 1 0 {case['resume_pc']:016X}", *lines[resume - 1:]], "restore")
    refuses([*lines[:resume - 1], lines[resume - 1][:-8] + f"{_NOP:08X}", *lines[resume:]], "bypassed")


def cases() -> list[Case]:
    return [Case("holdfast-packet-entry-replays-bound-elf-and-trace", _fixture_replays),
            Case("holdfast-packet-entry-refuses-guard-memory-effect", _guard_read_refuses),
            Case("holdfast-packet-entry-complete-framing-result", _framing_result_refusals),
            Case("holdfast-packet-entry-refuses-omitted-guard-instructions", _guard_path_omissions_refuse),
            Case("holdfast-packet-entry-retained-trace-refusals", _retained_trace_refusals),
            Case("holdfast-packet-entry-compiler-process-log-refusals", _compiler_process_logs_refusals),
            Case("holdfast-packet-caller-idl-and-initialization", _caller_trace_controls)]
