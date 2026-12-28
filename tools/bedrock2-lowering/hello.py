#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproduce M1.7's client with Q39's production compiler or check the Q45 candidate.

Only the client assembly is exportable. All C, prover products, traces and native
receipts stay in the explicitly selected native build lane. No runtime is linked.
"""

import argparse
import dataclasses
import gzip
import importlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import cast

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from ci import paired_benchmark  # noqa: E402
from vos import (  # noqa: E402
    asm,
    compiler_diff,
    compiler_provenance,
    differential,
    env,
    image,
    native_build,
    receipts,
    rocqterm,
    simulator_build,
    trace,
)
from vos.jsonc import Json  # noqa: E402
from vos.jsonutil import unique_object  # noqa: E402

regenerate = importlib.import_module("bedrock2-lowering.regenerate")
COMPILER_SHA256 = "72f7895dafb721732fbc31c8cd48fd0ac9d900dadc4f704405a5bd5d133cce7a"
Q45_LOCK = "docs/implementation/evidence/opam-20261224/contained-compiler.lock"
Q45_BUILD = "docs/implementation/retained-evidence/q39/rocq-931-qualification-20261227/check-1.json"
Q45_BUILD_SHA256 = "4e85c7f82f23390eb3a250495fff4ae6f135515c361d3f4a224185612b5e8d65"
BASELINE = "docs/implementation/retained-evidence/dependencies-20261227/arm64/hello-production.json.gz"
BASELINE_SHA256 = "ba4f04a2412f782ca9896029165e55421f390d09de4fb92a6c2a2796d4aafd6b"
MESSAGE = b"Hello, world!\n"
MEMBER = "gallina-hello"
INPUTS = ("tools/bedrock2-lowering", "tools/opam/rupicola.lock", "tools/vos",
          "tools/generated/dialect-table.json", "model/config/verifiedos.json",
          compiler_provenance.LOCK)


def sha(path: Path) -> str:
    return receipts.digest(path)


def json_write(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8", newline="\n")


def accepted_compiler(ccomp: Path, *, candidate: bool = False) -> tuple[dict[str, Json], dict[str, str]]:
    if candidate:
        frozen = (ROOT / Q45_BUILD).read_bytes()
        if receipts.digest_bytes(frozen) != Q45_BUILD_SHA256:
            raise ValueError("Q45 compiler qualification record changed")
        selected = json.loads(frozen, object_pairs_hook=unique_object)
        provenance, files = compiler_provenance.read(ccomp, ROOT / Q45_LOCK)
        if (provenance != selected["provenance"]
                or files[str(ccomp.parent / "build-result.json")] != selected["qualified_receipt"]
                or files[str(ccomp.parent / "build-inputs.json")] != selected["build_inputs"]
                or files[str(ROOT / Q45_LOCK)] != selected["native_export"]):
            raise ValueError("compiler differs from sealed Q45 build 1")
        return provenance, files
    if sha(ccomp) != COMPILER_SHA256:
        raise ValueError("compiler differs from Q39's locked rebuilt executable")
    return compiler_provenance.read(ccomp, ROOT / compiler_provenance.LOCK)


def model_receipt(root: Path, simulator: Path, path: Path, *,
                  hosted_revision: str | None = None) -> tuple[dict[str, object], dict[str, str]]:
    """Distinguish the narrow replay dependency from a complete model acceptance."""
    raw = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    if not isinstance(raw, dict):
        raise TypeError("model receipt must be an object")
    if hosted_revision is None and raw.get("schema") == simulator_build.SCHEMA:
        focused = simulator_build.read(root, simulator, path)
        return dict(focused), receipts.inputs(root, "model")
    if (type(raw.get("schema")) is not int or raw["schema"] != 1 or type(raw.get("exit_code")) is not int
            or raw["exit_code"] != 0
            or raw.get("stages") != {"configure": 0, "build": 0, "ctest": 0}
            or any(type(value) is not int for value in raw["stages"].values())
            or not isinstance(raw.get("identity"), dict)
            or not isinstance(raw["identity"].get("inputs"), dict)
            or not isinstance(raw["identity"].get("tools"), dict)
            or not raw["identity"]["tools"]
            or not isinstance(raw["identity"].get("generator_inputs"), dict)
            or not raw["identity"]["generator_inputs"]
            or not isinstance(raw.get("native_inputs"), dict)
            or not raw["native_inputs"]
            or any(not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None
                   for value in raw["identity"]["tools"].values())
            or not isinstance(raw.get("artifacts"), dict)
            or raw["artifacts"].get(simulator_build.ARTIFACT) != sha(simulator)):
        raise ValueError("model receipt does not record a successful complete model build")
    selected = {name: digest for name, digest in raw["identity"]["inputs"].items()
                if name.startswith("model/")}
    if selected != receipts.inputs(root, "model"):
        raise ValueError("complete current model source population differs from built source")
    if hosted_revision is not None:
        from ci import wasm_oracle_qualification as oracle
        snapshot = path.parent
        if (simulator != snapshot / "sail_riscv_sim" or path.name != "model-build.json"
                or raw.get("extra_options") != [] or raw.get("log_sha256") != sha(snapshot / "model-build.log")):
            raise ValueError("expected a production model snapshot with its matching build log")
        oracle.model_snapshot(snapshot, hosted_revision, platform.machine(), "https://github.com/symbiogenesis/FreeHold")
        return cast("dict[str, object]", raw), cast("dict[str, str]", selected)
    for executable, digest in raw["identity"]["tools"].items():
        if sha(Path(executable)) != digest:
            raise ValueError("complete model producer bytes changed")
    build = simulator.parent.parent
    native_build.verify(raw["native_inputs"], build, root / "model")
    sail = simulator_build._cache_value((build / simulator_build.CACHE).read_text(encoding="utf-8"),
                                        "SAIL_BIN")
    if raw["identity"]["generator_inputs"] != rocqterm.generator_identity(sail):
        raise ValueError("complete model generator library or plugins changed")
    return cast("dict[str, object]", raw), cast("dict[str, str]", selected)


def lowering_identity() -> dict[str, str]:
    """Bind the installed prover and its complete installed Rocq library trees."""
    found = regenerate._run(["opam", "var", f"--switch={regenerate.SWITCH}", "prefix"],
                            timeout=30)
    found.check_returncode()
    prefix = Path(found.stdout.strip())
    files = [prefix / "bin" / name for name in ("coqc", "coqchk", "rocq")]
    for variable, name in (("ROCQLIB", "coq"), ("ROCQRUNTIMELIB", "rocq-runtime")):
        override = os.environ.get(variable)
        if override is not None and Path(override).resolve() != (prefix / "lib" / name).resolve():
            raise ValueError(f"{variable} selects a library outside the pinned switch")
    for name in ("coq", "coq-core", "rocq-core", "rocq-runtime"):
        directory = prefix / "lib" / name
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError(f"missing installed prover library tree: {directory}")
        if name == "rocq-runtime" and not any(
            plugin.is_file() for plugin in (directory / "plugins").rglob("*.cmxs")
        ):
            raise ValueError(f"missing native Rocq plugins: {directory}")
        for path in directory.rglob("*"):
            if path.is_symlink() and path.is_dir():
                raise ValueError(f"unsupported library directory symlink: {path}")
            if path.is_file():
                files.append(path)
    return {path.relative_to(prefix).as_posix(): sha(path) for path in sorted(files)}


def client_c(raw: str, harness: str) -> str:
    """Retain the printed value function verbatim, excluding the unused preamble."""
    boundary = "uintptr_t hello_char(uintptr_t index) {"
    if raw.count(boundary) != 1:
        raise ValueError("ambiguous printed hello_char boundary")
    function = raw[raw.index(boundary):]
    if "_br2_" in function or "#include" in function or "memcpy" in function:
        raise ValueError("the scalar client depends on the external runtime preamble")
    return ("/* SPDX-License-Identifier: Apache-2.0 */\n"
            "typedef unsigned long uintptr_t;\n" + function + "\n" + harness)


def wrapper(stream: str) -> str:
    """Use the accepted driver setup, then check and print actual client output."""
    setup, ending = compiler_diff.PROLOGUE.split("        call    main\n", 1)
    setup += """        li      t0, hello_values
        csetaddr c10, c4, t0
        csetboundsimm c10, c10, 112
        li      t0, hello_slots
        csetaddr c11, c4, t0
        csetboundsimm c11, c11, 112
        call    main
        li      gp, 1
        bnez    a0, __vos_fail
        li      t0, hello_values
        csetaddr c12, c4, t0
        li      t0, tohost
        csetaddr c31, c4, t0
"""
    for i, byte in enumerate(MESSAGE):
        setup += (f"        li      gp, {i + 2}\n"
                  f"        ld      t2, {i * 8}(c12)\n"
                  f"        li      t1, {byte}\n"
                  "        bne     t2, t1, __vos_fail\n"
                  f"        li      t1, {compiler_diff.HTIF_PUTCHAR:#x}\n"
                  "        or      t0, t1, t2\n"
                  "        sd      t0, 0(c31)\n")
    setup += "        li      gp, 0\n        li      a0, 0\n"
    return ("# SPDX-License-Identifier: Apache-2.0\n"
            "# Generated client program: tools/bedrock2-lowering/hello.py.\n"
            "# Inputs: HelloWorld.v (Rupicola derivation), hello_harness.c.\n"
            "# No compiler source, runtime or library code is included.\n" + setup + ending
            + compiler_diff.normalize(stream) + compiler_diff.EPILOGUE
            + "        .align 3\nhello_values:\n        .space 112\n"
              "hello_slots:\n        .space 112\n")


def slot_roundtrips(records: list[str], base: int, count: int) -> list[int]:
    """Require an intact tagged reload from every declared client pointer slot.

    Writes from the whole trace invalidate overlapping candidates. Frame saves
    cannot count because only the image's hello_slots interval is accepted.
    """
    written: dict[int, str] = {}
    matched: set[int] = set()
    slots = set(range(base, base + 8 * count, 8))
    for record in records:
        parts = record.split()
        if not parts or parts[0] not in ("W", "R"):
            continue
        if trace.COMMIT_RE.fullmatch(record) is None:
            raise ValueError("malformed memory trace record")
        address, width = int(parts[1], 16), int(parts[2])
        if width <= 0 or len(parts[4]) != 2 * width:
            raise ValueError("malformed memory access width/value")
        capability = width == 8 and address in slots and parts[3] == "1"
        if parts[0] == "W":
            for slot in slots:
                if address < slot + 8 and slot < address + width:
                    written.pop(slot, None)
            if capability:
                written[address] = parts[4]
        elif capability and written.get(address) == parts[4]:
            matched.add(address)
    return sorted(matched)


def controls(text: str, stage: Path, simulator: Path) -> dict[str, object]:
    """Execute compiling defects in client values and client capability storage."""
    mutants = (
        ("wrong-gallina-character", " addi x6, x0, 72\n", " addi x6, x0, 73\n", 2),
        ("untagged-client-slot", " sc c13, 0(c14)\n", " sd x13, 0(c14)\n", 284),
        ("missing-client-store", " sc c13, 0(c14)\n", " nop\n", 284),
    )
    results: dict[str, object] = {}
    for name, old, new, expected in mutants:
        if text.count(old) != 1:
            raise ValueError(f"control site missing or ambiguous: {name}")
        source = stage / f"{name}.s"
        source.write_text(text.replace(old, new), encoding="utf-8", newline="\n")
        elf = stage / f"{name}.elf"
        asm.assemble_file(source, elf)
        emulator_run = compiler_diff.run_image([str(simulator)], ROOT / "model/config/verifiedos.json",
                                      elf, stage)
        if emulator_run.code != expected or emulator_run.verdict not in ("fail", "trap") or not emulator_run.record_count:
            raise ValueError(f"live target control survived or did not run: {name}: {emulator_run}")
        results[name] = {"image_sha256": sha(elf), "assembled": True,
                         "verdict": emulator_run.verdict, "code": emulator_run.code,
                         "records": emulator_run.record_count, "digest": emulator_run.trace_digest}
    return results


def check_mode(args: argparse.Namespace) -> None:
    if args.q45_candidate:
        if not args.check or not args.controls or args.export:
            raise ValueError("Q45 requires --check --controls and forbids --export")
        if not args.model_snapshot or args.simulator or args.model_receipt:
            raise ValueError("Q45 requires --model-snapshot alone for emulator inputs")
        if Path(args.config).resolve() != Path(args.ccomp).resolve().parent / "compcert.ini":
            raise ValueError("Q45 requires the sealed compiler's own configuration")
    elif args.model_snapshot or not args.simulator or not args.model_receipt:
        raise ValueError("Q39 requires --simulator and --model-receipt")


def check_baseline(report: dict[str, object]) -> None:
    frozen = (ROOT / BASELINE).read_bytes()
    if receipts.digest_bytes(frozen) != BASELINE_SHA256:
        raise ValueError("Q39 client reference changed")
    production = json.loads(gzip.decompress(frozen), object_pairs_hook=unique_object)
    if production["compiler_sha256"] != COMPILER_SHA256:
        raise ValueError("client reference does not use the locked Q39 compiler")
    for key in ("client_c_sha256", "config_sha256", "assembly_sha256", "image_sha256", "member",
                "slot_addresses", "output_hex", "verdict", "code", "controls"):
        if report[key] != production[key]:
            raise ValueError(f"Q45 client differs from production in {key}")


def native(args: argparse.Namespace) -> int:
    check_mode(args)
    stage = Path(args.stage)
    if not stage.is_absolute():
        raise ValueError("stage must be absolute")
    stage = stage.resolve()
    if not stage.is_relative_to(Path("/root/build")):
        raise ValueError("stage must be an absolute directory under /root/build")
    if stage.is_relative_to(ROOT) or ROOT.is_relative_to(stage):
        raise ValueError("stage overlaps a source checkout")
    ccomp = Path(args.ccomp).resolve()
    provenance, provenance_files = accepted_compiler(ccomp, candidate=args.q45_candidate)
    revision = None
    lane = env.lane_of(ROOT, declared=False)
    paths = INPUTS
    if args.q45_candidate:
        if not lane or env.lane_root(lane).resolve() not in stage.parents:
            raise ValueError("Q45 requires a fresh stage inside the assigned worktree lane")
        paired_benchmark.require_clean_checkout(ROOT, "Q45 requires a clean checkout")
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        snapshot = Path(args.model_snapshot).resolve(strict=True)
        simulator, model_path = snapshot / "sail_riscv_sim", snapshot / "model-build.json"
        paths = (*INPUTS, Q45_LOCK, Q45_BUILD, BASELINE, "tools/ci/wasm_oracle_qualification.py",
                 "tools/ci/paired_benchmark.py", f"corpus/{MEMBER}.s")
    else:
        simulator, model_path = Path(args.simulator).resolve(), Path(args.model_receipt)
    stage.mkdir(parents=True, exist_ok=not args.q45_candidate)
    (stage / "result.json").unlink(missing_ok=True)
    inputs = receipts.inputs(ROOT, *paths)
    external_paths = [ccomp, simulator, Path(args.config), model_path]
    if revision is not None:
        external_paths.extend([model_path.parent / "snapshot.json", model_path.parent / "model-build.log"])
    external = {str(path): sha(path) for path in external_paths}
    lowering_environment = regenerate.environment()
    lowering_files = lowering_identity()
    model, selected = model_receipt(ROOT, simulator, model_path, hosted_revision=revision)
    json_write(stage / "model-receipt.json", model)

    derivation = stage / "derivation"
    regenerate.stage_sources(derivation, [HERE / "HelloWorld.v"])
    (derivation / "hello_char.out").unlink(missing_ok=True)
    derived = regenerate.coqc(derivation, "HelloWorld.v")
    if derived.code or derived.assumptions != "Closed under the global context":
        raise ValueError(f"derivation refused: {derived}")
    kernel = regenerate._run(regenerate._in_switch(["coqchk", "-silent", "HelloWorld"]),
                             cwd=derivation, timeout=900)
    (stage / "kernel.log").write_text(kernel.stdout + kernel.stderr, encoding="utf-8")
    if kernel.returncode:
        raise ValueError("Rupicola client kernel check failed")
    raw_c = regenerate.extract_c(derivation, "hello_char")
    source = stage / "hello.c"
    source.write_text(client_c(raw_c.path.read_text(encoding="utf-8"),
                               (HERE / "hello_harness.c").read_text(encoding="utf-8")),
                      encoding="utf-8", newline="\n")
    config = stage / "compcert.ini"
    config.write_bytes(Path(args.config).read_bytes())
    compiled = compiler_diff.compile_c(
        [str(ccomp), "-conf", str(config), "-fverifiedos-typed"], source, stage / "compiled")
    json_write(stage / "compile.json", compiler_diff.compiled_json(compiled))
    if compiled.exit_code or compiled.stream is None:
        raise ValueError(f"compiler refused client: {compiled.diagnostics}")
    # This client must contain only its two functions. Undefined calls cannot
    # silently pull in a runtime because the in-tree assembler has no linker.
    functions = re.findall(r"(?m)^\s*\.globl\s+(\w+)\s*$", compiled.stream)
    if sorted(functions) != ["hello_char", "main"]:
        raise ValueError(f"unexpected compiler-emitted function population: {functions}")
    text = wrapper(compiled.stream)
    assembly = stage / f"{MEMBER}.s"
    assembly.write_text(text, encoding="utf-8", newline="\n")
    assembler = asm.Assembler(text, f"{MEMBER}.s")
    sections, symbols, entry = assembler.assemble()
    elf = stage / f"{MEMBER}.elf"
    image.write_elf(elf, sections, symbols, entry)
    terminal = stage / "terminal.txt"
    terminal.unlink(missing_ok=True)
    argv = [str(simulator), "--config", str(ROOT / "model/config/verifiedos.json"),
            "--trace-commit", "--inst-limit", "100000", "--terminal-log", str(terminal), str(elf)]
    process = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30)
    emulator_output = process.stdout + process.stderr
    (stage / "trace.log").write_text(emulator_output, encoding="utf-8")
    records = trace.normalize_commit(emulator_output.splitlines())
    verdict, code, detail = compiler_diff.htif_verdict(emulator_output, process.returncode)
    slots = slot_roundtrips(records, symbols["hello_slots"][1], len(MESSAGE))
    if (verdict != "pass" or code != 0 or not records
            or len(slots) != len(MESSAGE) or terminal.read_bytes() != MESSAGE):
        raise ValueError(f"target refused: {verdict} {code} {detail}; {len(slots)} slot roundtrips")
    negative = controls(text, stage, simulator) if args.controls else {}
    if inputs != receipts.inputs(ROOT, *paths):
        raise ValueError("source inputs changed during reproduction")
    if external != {str(path): sha(path) for path in external_paths}:
        raise ValueError("external producer inputs changed during reproduction")
    if accepted_compiler(ccomp, candidate=args.q45_candidate) != (provenance, provenance_files):
        raise ValueError("contained compiler source, receipts or locked toolchain changed during reproduction")
    model_receipt(ROOT, simulator, model_path, hosted_revision=revision)
    if lowering_environment != regenerate.environment():
        raise ValueError("lowering environment changed during reproduction")
    if lowering_files != lowering_identity():
        raise ValueError("installed lowering libraries or prover changed during reproduction")
    if selected != receipts.inputs(ROOT, "model"):
        raise ValueError("model inputs changed during reproduction")
    report: dict[str, object] = {"schema": "verifiedos-gallina-hello/1", "inputs": inputs,
              "external_inputs": external, "lowering_environment": lowering_environment,
              "lowering_files": lowering_files,
              "compiler_sha256": sha(ccomp), "simulator_sha256": sha(simulator),
              "compiler_provenance": provenance, "compiler_receipts_sha256": provenance_files,
              "config_sha256": sha(config), "model_receipt_sha256": sha(model_path),
              "model_inputs": selected, "derivation": dataclasses.asdict(derived),
              "kernel_exit": kernel.returncode, "c_sha256": sha(raw_c.path),
              "client_c_sha256": sha(source), "assembly_sha256": sha(assembly),
              "image_sha256": sha(elf), "image_bytes": elf.stat().st_size,
              "slot_addresses": slots, "trace_sha256": sha(stage / "trace.log"),
              "controls": negative,
              "member": {"name": MEMBER, "source": assembly.name,
                         "checks": differential.count_checks(text), "records": len(records),
                         "digest": trace.digest(records)},
              "verdict": verdict, "code": code, "output_hex": terminal.read_bytes().hex()}
    if args.check:
        tracked = ROOT / "corpus" / assembly.name
        if tracked.read_bytes() != assembly.read_bytes():
            raise ValueError("tracked client assembly differs from reproduction")
    if revision is not None:
        check_baseline(report)
        paired_benchmark.verify_unchanged_checkout(ROOT, revision)
        report.update(schema="freehold-q45-gallina-hello/1", revision=revision, lane=lane,
                      model_snapshot_sha256=external[str(model_path.parent / "snapshot.json")])
    if args.export:
        (ROOT / "corpus" / assembly.name).write_bytes(assembly.read_bytes())
    json_write(stage / "result.json", report)
    print(json.dumps({key: report[key] for key in ("member", "image_sha256", "assembly_sha256",
                                                 "verdict", "code")}, indent=2))
    return 0


def main() -> int:
    if os.name == "nt":
        argv = [regenerate._guest_path(arg) if regenerate.WINDOWS_PATH.match(arg) else arg
                for arg in sys.argv[1:]]
        return subprocess.run(["wsl", "-u", "root", "-e", "python3",
                               regenerate._guest_path(str(Path(__file__).resolve())), *argv],
                              check=False).returncode
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--stage", required=True)
    parser.add_argument("--ccomp", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--simulator")
    parser.add_argument("--model-receipt")
    parser.add_argument("--q45-candidate", action="store_true", help="check sealed build 1 against Q39")
    parser.add_argument("--model-snapshot", help="unpacked hosted snapshot for the Q45 trial")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    try:
        return native(args)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"hello-world: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
