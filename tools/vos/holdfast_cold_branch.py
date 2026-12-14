# SPDX-License-Identifier: Apache-2.0
"""Check the first-slice scalar negative control in a portable packet handoff."""

import hashlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from vos import asm, boot, compiler_diff, composition_packet, image, package_artifacts, trace

_BASELINE: Final = "purecap_pass"
_COLD: Final = "scalar-cold-branch/vector-error-branch"


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _processes(receipt: Mapping[str, Any]) -> dict[str, Any]:
    return {_BASELINE: receipt["purecap_cheri_runs"]["pass"]["process"], _COLD: receipt["scalar_cold_branch"]["process"]}


def identities(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Select stable executable and simulator output identities across build directories."""
    control = receipt["scalar_cold_branch"]
    if (type(control["pc"]) is not int or not asm.TEXT_BASE <= control["pc"] < asm.DATA_BASE or control["pc"] % 4
            or type(control["word"]) is not int or control["word"] != composition_packet.SCALAR_COLD_BRANCH_WORD):
        raise ValueError("invalid scalar mutation site or word")
    result = {"pc": control["pc"], "word": control["word"]}
    artifacts = receipt["artifacts_sha256"]
    files = receipt["execution_inputs"]["files"]
    for name, process in _processes(receipt).items():
        stem = f"{receipt['directory']}/{name}"
        log = stem + ".sail.log"
        command = [
            files["simulator"]["path"], "--config", files["profile"]["path"], "--trace-commit",
            "--inst-limit", str(compiler_diff.INST_LIMIT), "--terminal-log", stem + ".term", stem + ".elf",
        ]
        if (process["command"] != command or type(process["returncode"]) is not int or process["returncode"] != 0
                or process["log"] != log or process["log_sha256"] != artifacts[log]):
            raise ValueError(f"{name} simulator process differs")
        subjects = {"elf": artifacts[stem + ".elf"], "stdout": process["stdout_sha256"]}
        for digest in (*subjects.values(), artifacts[log], process["stderr_sha256"]):
            if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
                raise ValueError(f"{name} malformed subject digest")
        result[name] = subjects
    return result


def _text(raw: bytes) -> bytes:
    elf = image.read_fixed_loads(raw)
    if elf.entry != asm.TEXT_BASE or [(s.address, s.flags) for s in elf.segments] != [
        (asm.TEXT_BASE, image.PF_R | image.PF_X), (asm.DATA_BASE, image.PF_R | image.PF_W),
    ]:
        raise ValueError("unexpected purecap harness layout")
    return elf.segments[0].data


def _verify_mutation(original: bytes, changed: bytes, pc: int) -> None:
    text = _text(original)
    composition_packet.verify_scalar_profile_words(text, asm.TEXT_BASE)
    sections, _, symbols = package_artifacts._elf_symbols(original)
    targets = [(section, value) for name, _, section, value in symbols if name == b"__slice_fail"]
    if len(targets) != 1 or targets[0][1] != pc or not 0 < targets[0][0] < len(sections):
        raise ValueError("scalar mutation must target the sole failure return")
    section = sections[targets[0][0]]
    offset = pc - asm.TEXT_BASE
    if section[3] != asm.TEXT_BASE or offset < 0 or text[offset:offset + 4] != bytes.fromhex("1b051000"):
        raise ValueError("failure return must set a0 to one")
    site = section[4] + offset
    word = composition_packet.SCALAR_COLD_BRANCH_WORD
    if changed != original[:site] + word.to_bytes(4, "little") + original[site + 4:]:
        raise ValueError("expected only the one-word scalar mutation")
    mutant = _text(changed)
    try:
        composition_packet.verify_scalar_profile_words(mutant, asm.TEXT_BASE)
    except composition_packet.PacketPackageError as exc:
        if f"(pc {pc:#x}): {word:#010x}" not in str(exc):
            raise
    else:
        raise ValueError("scalar profile accepted the cold vector instruction")


def verify(directory: Path, receipt: Mapping[str, Any], expected: Mapping[str, Any]) -> dict[str, Any]:
    """Recheck both exact ELFs, process streams, passing exits and architectural effects."""
    images = {name: (directory / f"{name}.elf").read_bytes() for name in (_BASELINE, _COLD)}
    if any(_sha(raw) != expected[name]["elf"] for name, raw in images.items()):
        raise ValueError("control ELF digest differs")
    _verify_mutation(images[_BASELINE], images[_COLD], expected["pc"])
    runs: dict[str, list[str]] = {}
    for name, process in _processes(receipt).items():
        raw = (directory / f"{name}.sail.log").read_bytes()
        split, tail = process["stdout_bytes"], process["stderr_bytes"]
        if (type(split) is not int or type(tail) is not int or min(split, tail) < 0 or split + tail != len(raw)
                or _sha(raw) != process["log_sha256"] or _sha(raw[:split]) != expected[name]["stdout"]
                or _sha(raw[split:]) != process["stderr_sha256"]):
            raise ValueError(f"{name} simulator stream binding differs")
        lines = raw[:split].decode("utf-8").splitlines()
        diagnostics = raw[split:].decode("utf-8").splitlines()
        if trace.normalize_commit(diagnostics) or any(line.startswith(("SUCCESS", "FAILURE")) for line in diagnostics):
            raise ValueError(f"{name} simulator effects or verdict on stderr")
        executable = image.ExecutableImage(((asm.TEXT_BASE, _text(images[name])),))
        observation = boot.project(lines, {expected["pc"]: "failure"}, asm.DATA_BASE,
                                   image_word=executable.word, strict_trace=True)
        records = trace.normalize_commit(lines)
        if (observation.trace_finding is not None or observation.instruction_findings or observation.verdict != "SUCCESS"
                or observation.htif_exit != 0 or "TRAP" in observation.events or "ENTER failure" in observation.events
                or not records or not records[0].startswith(f"I {asm.TEXT_BASE:016X} ")):
            raise ValueError(f"{name} requires an image-bound passing trace with the failure branch untaken")
        runs[name] = records
    records = runs[_BASELINE]
    if runs[_COLD] != records:
        raise ValueError("cold-branch normalized Sail records differ")
    passing = receipt["purecap_cheri_runs"]["pass"]
    if (type(passing["records"]) is not int or passing["records"] != len(records) or passing["trace_digest"] != trace.digest(records)
            or passing["verdict"] != "pass" or type(passing["code"]) is not int or passing["code"] != 0):
        raise ValueError("passing control summary differs")
    return {"pc": expected["pc"], "word": expected["word"], "records": len(records),
            "normalized_trace_sha256": trace.CommitDigest(records).hexdigest()}
