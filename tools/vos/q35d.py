# SPDX-License-Identifier: Apache-2.0
"""Bounded Q35d execution on the private canonical term at the reviewed development pin."""

import os
import re
import shutil
import subprocess
import tempfile
from itertools import batched
from pathlib import Path
from typing import Any

from ci import sail_emitter_qualification as emitter
from vos import asm, env, holdfast_pin, holdfast_q35, image, receipts

ENTRY = "q35d-stage0-entry-d52b107-20261206"
ENTRY_SHA = "907afbae1c23c4ed60ea0f75ff755814e49868cbc48a568cd40aafce729b24de"
CANONICAL = "holdfast-canonical-input-d52b107-20261206"
CANONICAL_SHA = "26be7f155da68f460aa5b2bfbc08a8324a8ee73de9ee12a92f189e8ad69ce63f"
TEMPLATE = "tools/q35d/Stage0.v.in"
ORACLE = "proofs/CyclicExecutive.v"
KERNEL = "corpus/kernel-instance.s"
LIMIT_SECONDS = 1800
LIMIT_BYTES = 16_000_000_000


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(f"Q35d Stage 0: {message}")


def _kernel(root: Path, binding: dict[str, Any]) -> bytes:
    """Assemble again and install only bytes from the verified physical load."""
    source = (root / KERNEL).read_bytes()
    _require(receipts.digest_bytes(source) == binding["source_sha256"], "kernel source differs")
    assembler = asm.Assembler(source.decode("utf-8"))
    raw = image.elf_bytes(*assembler.assemble())
    _require(receipts.digest_bytes(raw) == binding["image_sha256"], "kernel ELF differs")
    start, end = assembler.symbols["vos_slot_disjoint"], assembler.symbols["vos_slot_in_frame"]
    _require((start, end) == (binding["start"], binding["end_exclusive"]), "function extent differs")
    loads = image.read_fixed_loads(raw)
    segment, = [s for s in loads.segments if s.flags & image.PF_X
                and s.address <= start < end <= s.address + len(s.data)]
    text = segment.data[start - segment.address:end - segment.address]
    sites = [s for s in assembler.sites if start <= s.address < end]
    _require(text.hex() == binding["hex"] and receipts.digest_bytes(text) == binding["bytes_sha256"]
             and [s.address for s in sites] == list(range(start, end, 4))
             and b"".join(s.word.to_bytes(4, "little") for s in sites) == text,
             "installed instructions differ from byte binding")
    return text


def _between(source: str, start: str, end: str) -> str:
    _require(source.count(start) == 1, f"missing or ambiguous input {start}")
    index = source.index(start)
    return source[index:source.index(end, index)]


def render(root: Path, probe: holdfast_q35._Bundle) -> str:
    """Stage exact [slot disjointness](../../proofs/CyclicExecutive.v#disjoint) and entry inputs."""
    code = _kernel(root, probe.document("byte-binding.json"))
    kernel = (root / ORACLE).read_text(encoding="utf-8")
    entry = probe.member("entry-probe.v.txt").decode("utf-8")
    # Preserve the checked capability constructors and typed sparse register store.
    inputs = (
        _between(kernel, "Record Slot (T : Type)", "(* Admission depends")
        + _between(kernel, "Definition disjoint {T", "Fixpoint disjoint_from")
        + _between(entry, "Local Open Scope Z_scope.", "Definition entry_regs")
        + "Definition text_bytes : list Z := [\n  "
        + ";\n  ".join("; ".join(map(str, line)) for line in batched(code, 16, strict=False))
        + "].\n"
    )
    template = (root / TEMPLATE).read_text(encoding="utf-8")
    _require(template.count("(* INPUTS *)") == 1, "missing or ambiguous input marker")
    return template.replace("(* INPUTS *)", inputs)


def observations(stdout: bytes, probe: holdfast_q35._Bundle) -> list[dict[str, object]]:
    """Require the prior entry capabilities, complete return paths and exact negative stops."""
    binding = probe.document("byte-binding.json")
    prefix = probe.member("probe.stdout.txt").split(b"= MissingRegister")[0]
    _require(stdout.startswith(prefix), "entry capability observations differ")
    body = " ".join(stdout[len(prefix):].decode("utf-8").split())
    entry = probe.member("entry-probe.v.txt").decode("utf-8")
    left = int(_between(entry, "Definition slot_left : Z := ", ".").split()[-1])
    controls = (f"= [MissingRegister pma_regions; ReadRefused {binding['end_exclusive'] - 2} 2; "
                f"ReadRefused {left + 8} 8; BadReturn] : list verdict")
    rows, separator, refusals = body.partition("] : list (Z * Z * Z * Z * bool * verdict) ")
    _require(rows.startswith("= [") and bool(separator), "missing return observations")
    _require(refusals == controls, "wrong PMA, byte or tag refusal")
    records: list[dict[str, object]] = []
    for (name, expected), row in zip((("overlap", False), ("touching", True), ("separated", True)),
                                     rows[3:].split("; "), strict=True):
        match = re.fullmatch(r"\((\d+), (\d+), (\d+), (\d+), (false|true), "
                             r"Returned (\d+) ([01]) ([1-9]\d*)\)", row)
        if match is None:
            raise ValueError(f"Q35d Stage 0: {name} did not return: {row}")
        a, width_a, b, width_b = map(int, match.groups()[:4])
        _require(width_a > 0 and width_b > 0 and max(a + width_a, b + width_b) < 2**64
                 and {"overlap": a < b + width_b and b < a + width_a,
                      "touching": a + width_a == b, "separated": b + width_b < a}[name],
                 f"wrong slot geometry for {name}")
        pc, value, steps = map(int, match.groups()[5:])
        _require((match[5] == "true") == expected and pc == binding["return_pc"]
                 and value == int(expected) and steps <= binding["instruction_count"],
                 f"{name} differs from the slot oracle, return PC or instruction budget")
        records.append({"case": name, "left": {"offset": a, "width": width_a},
                        "right": {"offset": b, "width": width_b}, "return_pc": pc, "retired": steps,
                        "disjoint": expected, "x10": value})
    return records


def _inputs(root: Path, term: Path, work: Path, probe: holdfast_q35._Bundle) -> dict[str, Any]:
    evidence = root / holdfast_pin.EVIDENCE_REL
    canonical = holdfast_q35._Bundle(evidence, f"{CANONICAL}/manifest.json", CANONICAL_SHA)
    report = probe.document("report.json")
    live = emitter.preflight_checkout(root)["model_inputs"]
    _require(canonical.document("current-input-binding.json")["model_inputs"] == live,
             "live model differs from the compiled term")
    _require(receipts.digest_bytes(canonical.member("candidate-generation.json"))
             == report["private_term_generation"]["sha256"], "generation identity differs")
    closure = canonical.document("closure-reading.json")
    _require(closure["compiled_objects"] == [item for item in report["private_term_files"]
                                            if item["path"].endswith(".vo")]
             and closure["kernel_check"]["exit"] == 0
             and closure["kernel_context_matches_retained"] is True,
             "kernel context does not bind the selected compiled objects")
    # Only the known compiled objects enter the unqualified load path.
    for item in report["private_term_files"]:
        source = term / Path(item["path"]).name
        _require(receipts.digest(source) == item["sha256"], f"private input differs: {source}")
        if source.suffix == ".vo":
            shutil.copyfile(source, work / source.name)
            _require(receipts.digest(work / source.name) == item["sha256"], "object copy changed")
    return report


def stage(root: Path, term: Path) -> dict[str, object]:
    """Evaluate in a fresh guest lane and export only the matched source, observations and identities."""
    _require(term.is_absolute(), "term must be an absolute guest path")
    lane = env.lane_of(root, declared=False)
    _require(bool(lane), "use an isolated linked worktree")
    base = env.lane_root(lane) / "q35d-stage0"
    _require(env.filesystem(base) not in env.CROSS_OS_FILESYSTEMS | env.VOLATILE_FILESYSTEMS | {""}
             and not base.is_symlink() and not base.resolve().is_relative_to(root),
             "guest lane requires persistent native storage")
    base.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=base))
    probe = holdfast_q35._Bundle(root / holdfast_pin.EVIDENCE_REL, f"{ENTRY}/manifest.json", ENTRY_SHA)
    report = _inputs(root, term, work, probe)
    compiled = env.rocq_command()
    _require(receipts.digest(Path(compiled[0])) == report["prover"]["sha256"], "prover differs")
    source = work / "Stage0.v"
    source.write_text(render(root, probe), encoding="utf-8", newline="\n")
    # Reuse the reviewed logical library roots, replacing both retired lane paths.
    flags = report["compiled_probe_argv"][2:-1]
    flags[flags.index(report["tool_cwd"])] = str(work)
    old = str(Path(report["private_term_files"][0]["path"]).parent)
    index = flags.index(old)
    _require(flags[index - 1:index + 2] == ["-R", old, ""], "unexpected canonical load path")
    del flags[index - 1:index + 2]
    argv = ["timeout", "-k", "5", str(LIMIT_SECONDS),
            "/usr/bin/time", "-f", "%e %M", "-o", "usage.txt", *compiled, *flags, source.name]
    result = subprocess.run(argv, cwd=work, capture_output=True, check=False,
                            env={**os.environ, "LC_ALL": "C"}, timeout=LIMIT_SECONDS + 15)
    (work / "stdout.txt").write_bytes(result.stdout)
    (work / "stderr.txt").write_bytes(result.stderr)
    _require(result.returncode == 0 and not result.stderr and source.with_suffix(".vo").is_file(),
             f"Rocq exit {result.returncode} in {work}: {result.stderr.decode(errors='replace')[:500]}")
    elapsed, peak = (work / "usage.txt").read_text(encoding="utf-8").split()
    _require(0 < float(elapsed) <= LIMIT_SECONDS and 0 < int(peak) * 1024 <= LIMIT_BYTES,
             "resource bound exceeded")
    cases = observations(result.stdout, probe)
    summary = {
        "scope": "Q35d Stage 0 private canonical reduction",
        "holdfast_revision": report["holdfast_pin"], "entry_manifest_sha256": ENTRY_SHA,
        "canonical_manifest_sha256": CANONICAL_SHA, "term": str(term), "work": str(work),
        "prover": report["prover"], "argv": argv, "exit": result.returncode,
        "elapsed_seconds": float(elapsed), "peak_rss_kib": int(peak), "cases": cases,
        "refusal_controls": ["NoPMA", "ShortText", "NoOffset", "DropStackTag"],
        "sources_sha256": {name: receipts.digest(root / name) for name in
                           (KERNEL, ORACLE, TEMPLATE, "tools/vos/q35d.py", "tools/vos/asm.py",
                            "tools/vos/image.py", "tools/vos/dialect.py", "model/config/verifiedos.json")},
        "production_qualification": False, "function_contracts_proved": False,
        "signed_image_bytes_independently_matched": False,
    }
    staging = root / "out" / "q35d-stage0"
    _require(staging.resolve() == staging, "staging path must stay inside the checkout")
    staging.mkdir(parents=True, exist_ok=True)
    export = Path(tempfile.mkdtemp(dir=staging))
    for name in ("Stage0.v", "stdout.txt", "stderr.txt", "usage.txt"):
        shutil.copyfile(work / name, export / name)
    receipts.write(export / "report.json", summary)
    return {"staged": str(export), **summary}
