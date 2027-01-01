# SPDX-License-Identifier: Apache-2.0
"""Reconstruct every protected packet guard refusal from the checked development caller."""

from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Any, Final

from vos import asm, dialect, holdfast_packet_entry, trace
from vos import composition_packet as packet
from vos import holdfast_packet_caller as caller
from vos import holdfast_packet_history as history
from vos.receipts import digest_bytes

type Record = Mapping[str, Any]
type Instruction = tuple[str, list[int]]
_UNITS: Final = (
    "span_layout", "entry_exclusion", "entry_bridge", "guard_words",
    "image_flow", "caller_words", "steps", "guard_matrix",
)
# Bind the generated proof input and ordered development ELF identities reviewed in the guest.
_PROOF: Final = "718cfe35f6eea69a3bf2cc73ba6b53ddfdab3881d7f36e7872d823a42f0ff66b"
_IMAGES: Final = "4630061624364b1ed3976c4c2631dac1ab5506ec8f77bc93168656a500d2dc2c"


def _probes(symbols: Record) -> Iterator[tuple[str, int, str, int]]:
    """Derive one argument and condition for every jump to the refusal stub."""
    guard = symbols[packet.CHECKED_ENTRY_SYMBOL]
    refusal = symbols[packet.REFUSAL_SYMBOL]
    program = packet.guard_program(guard, symbols[packet.BOUND_CHECK_SYMBOL], refusal, symbols[packet.RAW_ENTRY_SYMBOL])
    checks = {"cgettag": "tag", "cgetsealed": "sealed", "cgetaddr": "cursor",
              "andi": "alignment", "cgetlen": "length", "cgetperm": "permission"}
    roles = {reg: role for role, reg, _, _ in packet._GUARD_SPECS}
    reg = 0
    check = ""
    for index, (op, args) in enumerate(program):
        if op.startswith("cget"):
            reg = args[1]
        if op in checks:
            check = checks[op]
        if op in {"beq", "bne", "bltu"}:
            if args[-1] != refusal:
                raise ValueError("conditional guard target differs")
            reason = "overlap" if op == "bltu" else check
            yield f"{roles[reg]}_{reason}", reg, reason, index


def _caller(register: int, reason: str, start: int, guard: int) -> list[Instruction]:
    """Change one grant, retaining the derivation of every other argument."""
    code: list[Instruction] = []
    offset = 0
    for _, reg, size, rights in packet._GUARD_SPECS:
        fault = reason if reg == register else ""
        base = offset + {"overlap": -8, "alignment": 4}.get(fault, 0)
        length = size - 8 if fault == "length" else size
        mask = rights ^ 4 if fault == "permission" else rights
        code.extend([
            ("cincoffsetimm", [reg, 2, base]), ("addiw", [5, 0, length]), ("csetbounds", [reg, reg, 5]),
            ("addiw", [5, 0, mask]), ("candperm", [reg, reg, 5]),
        ])
        if fault == "tag":
            code.append(("addi", [reg, 0, 0]))
        elif fault == "sealed":
            distance = guard - (start + 4 * len(code))
            code.extend([("auipcc", [reg, 0]), ("cincoffsetimm", [reg, reg, distance]), ("csealentry", [reg, reg])])
        elif fault == "cursor":
            code.append(("cincoffsetimm", [reg, reg, 1]))
        offset += size
    distance = guard - (start + 4 * len(code))
    code.extend([("auipcc", [14, 0]), ("cincoffsetimm", [14, 14, distance]),
                 ("csealentry", [14, 14]), ("cjalr", [1, 14, 0])])
    return code


def _predict(reference: Record, words: Mapping[int, int], register: int, reason: str, site: int) -> tuple[dict[str, Any], bytes]:
    """Execute the prefix, altered caller, complete guard path and return through HTIF."""
    symbols = reference["symbols"]
    shift = {"tag": 4, "cursor": 4, "sealed": 12}.get(reason, 0)
    guard = reference["guard_pc"] + shift
    resume = reference["resume_pc"] + shift
    refusal = reference["refusal_pc"] + shift
    raw = symbols[packet.RAW_ENTRY_SYMBOL] + shift
    start = reference["resume_pc"] - 4 * (5 * len(packet._GUARD_SPECS) + 4)
    code = {pc: word for pc, word in words.items() if pc < start}
    code.update({pc + shift: word for pc, word in words.items() if reference["resume_pc"] <= pc < reference["guard_pc"]})
    for base, instructions in (
        (start, _caller(register, reason, start, guard)),
        (guard, packet.guard_program(guard, symbols[packet.BOUND_CHECK_SYMBOL] + shift, refusal, raw)),
    ):
        for i, (op, args) in enumerate(instructions):
            pc = base + i * 4
            code[pc] = dialect.encode(op, args, pc)

    machine = history._Execution()
    decoder = history.Decoder()
    counts: Counter[str] = Counter()
    visits = [0] * (reference["scalar_words"] + shift // 4)
    lines = [f"HTIF located at {asm.DATA_BASE:#x}", f"Entry point: {asm.TEXT_BASE:#x}"]
    frame = reference["result_address"] - packet._GUARD_SPECS[0][2]
    authority = {}
    path = []
    returned = False
    for index in range(history._LIMIT):
        pc = machine.pc
        if pc == guard:
            if (authority or machine.registers[1] != (1, caller._DEVELOPMENT_PCC | caller._BACKWARD | resume)
                    or machine.registers[14] != (1, caller._DEVELOPMENT_PCC | caller._FORWARD | guard)):
                raise ValueError("guard entry sentries differ")
            missing = register if reason in {"sealed", "tag"} else None
            authority = history.guard_authority(machine, frame, missing=missing)
        if pc == resume:
            if not authority or machine.registers[10] != (0, 1):
                raise ValueError("missing guard refusal")
            returned = True
        word = code[pc]
        op, args = decoder.decode(word)
        effects = machine.step(op, args)
        if authority and not returned:
            if any(effect.startswith(("R ", "W ")) for effect in effects):
                raise ValueError("guard touched memory")
            path.append(pc)
        counts[op] += 1
        visits[(pc - asm.TEXT_BASE) // 4] += 1
        lines.extend([f"I {index} {pc:016X} {word:08X}", *effects])
        if returned and effects == [f"W {asm.DATA_BASE:016X} 8 0 0000000000000001"]:
            break
    else:
        raise ValueError("guard caller failed to terminate")
    branch = guard + 4 * site
    history._match(path, [*range(guard, branch + 4, 4), refusal, refusal + 4], "guard path")
    observed = {"guard_pc": guard, "resume_pc": resume, "refusal_pc": refusal, "raw_reached": False,
                "guard_steps_executed": site + 1, "guard_memory_events": 0, "return_code": 1, "frame_address": frame}
    return {
        "word_index": site, "branch_pc": branch, "observed": observed,
        "guard_data_authority": authority, "retirements_by_word": visits,
        "replayed_instructions": dict(counts), "trace_digest": trace.digest(trace.normalize_commit(lines)),
    }, ("\n".join(lines) + "\nSUCCESS\n").encode("ascii")


def verified_cases(
    matrix: Record, reference: Record, truncated: bytes, tools: Record, sources: Mapping[str, str],
) -> dict[str, tuple[int, str, bytes]]:
    """Check the entire audit before exposing each argument, failing check and expected Sail output."""
    directory = holdfast_packet_entry._producer_path(matrix["directory"], "guard branch directory")
    words = {int(row.split()[1], 16): int(row.split()[2], 16)
             for row in trace.iter_commit(truncated.decode().splitlines()) if row.startswith("I ")}
    probes = list(_probes(reference["symbols"]))
    theorems = ["PacketGuardMatrix.refusal_path", "PacketGuardMatrix.complete",
                "GuardBranches.inventory", "GuardBranches.coverage"]
    units = {f"packet_{unit}.v": sources[f"tools/rocq/packet_{unit}.v"] for unit in _UNITS}
    units["GuardBranches.v"] = _PROOF
    cases = matrix["cases"]
    if not isinstance(cases, Mapping) or set(cases) != {name for name, *_ in probes}:
        raise ValueError("guard caller inventory differs")
    images = []
    predictions = {}
    for name, register, reason, site in probes:
        expected, stdout = _predict(reference, words, register, reason, site)
        process = history.simulator_process(tools, str(directory / name), stdout)
        log = process["log_sha256"]
        image = cases[name]["elf_sha256"]
        images.append((name, image))
        history._match(cases[name], {**expected, "process": process, "elf_sha256": image, "log_sha256": log}, name)
        predictions[name] = register, reason, stdout
        theorems.extend((f"GuardBranches.linked_{name}", f"GuardBranches.denied_{name}"))
    history._match(digest_bytes(history._canonical(images)), _IMAGES, "guard ELF identities")
    history._match(matrix, {
        "cases": cases, "directory": str(directory),
        "sites": [site for *_, site in probes], "rocq_verified": True, "theorems": theorems, "unit_sha256": units,
    }, "guard branch inventory")
    return predictions


def verify(matrix: Record, reference: Record, truncated: bytes, tools: Record, sources: Mapping[str, str]) -> dict[str, int]:
    """Summarize verified guard coverage without opening any path supplied by the audit."""
    cases = verified_cases(matrix, reference, truncated, tools, sources)
    retired = sum(sum(matrix["cases"][name]["retirements_by_word"]) for name in cases)
    return {"branches": len(cases), "theorems": len(matrix["theorems"]), "retired": retired}
