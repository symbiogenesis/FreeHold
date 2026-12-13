#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Replay Q49c against a retained native Sail build and pinned Verilator.

Run from the native guest with the checkout's Python version and a new output
directory on the lane's native filesystem. The model receipt identifies the
native build root. Supply the Sail library directory and Verilator executable.
"""

import argparse
import hashlib
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
from vos import corpus, jsonc, socmap  # noqa: E402

ROOT = TOOLS.parent
DECLARATION = "interfaces/device-registers.json"
TRIAL = "tools/cheri-equiv/q49c_block_protocol"
BLOCK = "rtl/vos_block_device.sv"
DECODE = "rtl/vos_soc_decode.sv"
RTL = (socmap.ARTIFACT, "rtl/generated/device_registers_pkg.sv",
       "rtl/vos_device_regs_pkg.sv", DECODE, "rtl/vos_device_route.sv", BLOCK, f"{TRIAL}.sv")
LIBRARIES = ("c_emulator/libriscv_model.a", "dependencies/softfloat/libsoftfloat.a",
             "sail_runtime/libsail_runtime.a")
REQUIRED_MODEL_SOURCES = ("model/model/sys/block_device.sail", "model/model/sys/platform.sail",
                          "model/model/sys/mem.sail", "model/model/unit_tests/test_block_device.sail",
                          "model/c_emulator/riscv_platform_if.cpp", socmap.COMPOSITION)
MODEL_SOURCE_PREFIXES = ("model/model/", "model/c_emulator/", "model/dependencies/",
                         "model/config/", "model/handwritten_support/", "model/sail_runtime/")
VERILATOR_RECEIPT = "docs/implementation/retained-evidence/q48a-pinned-verilator-20261130/receipt.json.archive.gz"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def matched_source_count(receipt: dict[str, Any]) -> int:
    if receipt.get("passed") is not True or receipt.get("inputs_unchanged") is not True:
        raise ValueError("model build receipt must report a passing run with unchanged inputs")
    recorded = receipt["identity"]["model_inputs"]
    matched = {name: sha for name, sha in recorded.items() if name.startswith(MODEL_SOURCE_PREFIXES)}
    if not set(REQUIRED_MODEL_SOURCES) <= matched.keys():
        raise ValueError("model receipt omitted a device or platform source")
    for name, sha in matched.items():
        source = ROOT / name
        if not source.resolve().is_relative_to(ROOT) or digest(source) != sha:
            raise ValueError(f"retained model build differs at {name}")
    return len(matched)


def fixture(output: Path) -> list[str]:
    config = jsonc.load(ROOT / socmap.COMPOSITION)
    if not isinstance(config, dict):
        raise TypeError("expected a composed platform")
    platform = config["platform"]
    if not isinstance(platform, dict):
        raise TypeError("expected a composed platform")
    block = platform["blkdev"]
    if not isinstance(block, dict) or block.get("supported") is not True:
        raise ValueError("expected an enabled block device")
    base, size = block["base"], block["size"]
    if type(base) is not int or type(size) is not int or base < 8 or size < 16 or size % 8:
        raise ValueError("invalid fixture aperture")
    block.update(block_bytes=8, block_count=1, write_steps=2, backing=list(range(8)))
    composition = output / "fixture.json"
    composition.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    endpoints = [name for name, aperture in platform.items()
                 if isinstance(aperture, dict) and aperture.get("supported") is True
                 and type(aperture.get("base")) is int and type(aperture.get("size")) is int]
    records = json.loads((ROOT / DECLARATION).read_text(encoding="utf-8"))["platform"]["blkdev"]["registers"]
    offsets = {record["name"]: record["offset"] for record in records}
    hole = next((offset for offset in range(0, size, 8) if offset not in offsets.values()), None)
    if hole is None:
        raise ValueError("the composed aperture supplies no interior hole")
    names = ("version", "status", "result", "block", "command", "ack", "data")
    values = (base, size, endpoints.index("blkdev"), *(offsets[name] for name in names), hole)
    return [str(composition), *(str(value) for value in values)]


def substitute(source: str, before: str, after: str) -> str:
    if source.count(before) != 1:
        raise ValueError(f"expected exactly one control anchor: {before}")
    return source.replace(before, after)


def controls() -> tuple[tuple[str, str, str, str], ...]:
    block = (ROOT / BLOCK).read_text(encoding="utf-8")
    decoder = (ROOT / DECODE).read_text(encoding="utf-8")
    wrong_endpoint = substitute(decoder, "'(i);\n      end\n    end\n  end\n\n  // The route",
                                "'(i == VosApBlkdev ? VosApUart : i);\n      end\n    end\n  end\n\n  // The route")
    busy = substitute(block, "default: if (data_window) rsp_error_o = status_q != Idle;",
                      "default: if (data_window) rsp_error_o = 1'b0;")
    early = substitute(block, "backend_commit_o = !reset_i && final_step && !backend_error_i;",
                       "backend_commit_o = !reset_i && status_q == Busy && step_i && !backend_error_i;")
    poll = substitute(block, "  logic accepted, data_window, final_step;",
                      "  logic accepted, data_window, final_step, polled_q;\n"
                      "  always_ff @(posedge clk_i) begin\n"
                      "    if (reset_i || status_q != Busy) polled_q <= 1'b0;\n"
                      "    else if (accepted && !req_write_i && req_offset_i == BLKDEV_STATUS_OFFSET)"
                      " polled_q <= 1'b1;\n"
                      "  end")
    poll = substitute(poll, "status_q == Busy && step_i && remaining_q == 1;",
                      "status_q == Busy && step_i && remaining_q == 1 && polled_q;")
    poll = substitute(poll, "if (status_q == Busy && step_i) begin",
                      "if (status_q == Busy && step_i && polled_q) begin")
    return (
        ("wrong-endpoint", DECODE, wrong_endpoint, "route-first: RTL selected the wrong endpoint"),
        ("busy-write", BLOCK, busy, "busy-staging-write: RTL register decision disagrees with Sail"),
        ("early-commit", BLOCK, early, "complete-first-step: RTL backend event position disagrees with Sail"),
        ("poll-dependent", BLOCK, poll, "complete-last-step: RTL backend event position disagrees with Sail"),
    )


def run(args: argparse.Namespace) -> None:
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    model_receipt_path = args.model_receipt.resolve()
    receipt_bytes = model_receipt_path.read_bytes()
    receipt = json.loads(receipt_bytes)
    model_source_count = matched_source_count(receipt)
    build = Path(receipt["build_root"]).resolve()
    libs = tuple(build / rel for rel in LIBRARIES)
    model = build / "c_emulator/sail_riscv_sim"
    if digest(model) != receipt["artifacts"]["c_emulator/sail_riscv_sim"]:
        raise ValueError("model executable disagrees with its build receipt")
    model_artifacts = {path: digest(path) for path in
                       (model, build / "sail_riscv_model.cpp", build / "sail_riscv_model.h", *libs)}
    if (ROOT / socmap.ARTIFACT).read_text(encoding="utf-8") != socmap.emit(ROOT):
        raise ValueError("generated RTL map differs from the declared composition")
    verilator = args.verilator.resolve()
    version = subprocess.check_output([verilator, "--version"], text=True).strip()
    pin = json.loads(corpus.scan_bytes(ROOT, VERILATOR_RECEIPT))["tool"]
    if version.split()[1:2] != [pin["version"]]:
        raise ValueError(f"expected Q48a's pinned Verilator, found {version}")
    tool_artifacts = {path: digest(path) for path in
                      (args.verilator_archive, verilator, verilator.with_name("verilator_bin"))}
    if (tool_artifacts[args.verilator_archive] != pin["release_archive_sha256"]
            or tool_artifacts[verilator.with_name("verilator_bin")] != pin["executable_sha256"]):
        raise ValueError("Verilator archive or executable differs from Q48a's pinned release")
    sources = {rel: digest(ROOT / rel) for rel in (*RTL, f"{TRIAL}.cpp", f"{TRIAL}.py", DECLARATION,
                                                   socmap.COMPOSITION, VERILATOR_RECEIPT)}
    fixture_args = fixture(output)
    validator = subprocess.run([model, "--validate-config", "--config", fixture_args[0]],
                               cwd=output, capture_output=True, text=True, check=True, timeout=30)
    (output / "validate.log").write_text(validator.stdout + validator.stderr, encoding="utf-8")
    cflags = shlex.join(("-std=c++17", f"-I{build}", f"-I{ROOT / 'model/c_emulator'}",
                        f"-I{args.sail_include.resolve()}"))
    ldflags = shlex.join([*(str(path) for path in libs), "-lgmp"])
    verdicts: dict[str, dict[str, object]] = {}
    for name, changed, contents, expected in (("baseline", "", "", ""), *controls()):
        obj = output / f"obj-{name}"
        paths = {rel: ROOT / rel for rel in RTL}
        if changed:
            mutant = output / name / Path(changed).name
            mutant.parent.mkdir()
            mutant.write_text(contents, encoding="utf-8")
            paths[changed] = mutant
        command = [verilator, "--cc", "--exe", "--build", "-j", "2", "-Wall",
                   "-Wno-UNUSEDSIGNAL", "-Wno-UNUSEDPARAM", "--Mdir", obj,
                   "--top-module", "q49c_block_protocol", "-CFLAGS", cflags, "-LDFLAGS", ldflags,
                   *paths.values(), ROOT / f"{TRIAL}.cpp"]
        with (output / f"{name}.build.log").open("w", encoding="utf-8") as log:
            subprocess.run(command, cwd=output, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
        completed = subprocess.run([obj / "Vq49c_block_protocol", *fixture_args], cwd=output,
                                   capture_output=True, text=True, check=False, timeout=30)
        (output / f"{name}.log").write_text(completed.stdout + completed.stderr, encoding="utf-8")
        if expected and (completed.returncode != 1 or completed.stderr.strip() != f"FAIL Q49c {expected}"):
            raise ValueError(f"{name}: did not execute and refuse at the expected comparison")
        observed = sum(line.partition(" ")[0].isdigit() for line in completed.stdout.splitlines())
        if not expected:
            passed = re.search(r"^PASS Q49c ([1-9][0-9]*) ordered", completed.stdout, re.MULTILINE)
            if completed.returncode or completed.stderr or passed is None or int(passed[1]) != observed:
                raise ValueError("baseline did not complete the comparison")
        verdicts[name] = {
            "exit_code": completed.returncode,
            "observations": observed,
            "expected_finding": expected or None,
            "mutated_source_sha256": digest(paths[changed]) if changed else None,
            "binary_sha256": digest(obj / "Vq49c_block_protocol"),
        }
    if (model_receipt_path.read_bytes() != receipt_bytes
            or any(digest(path) != sha for path, sha in model_artifacts.items())):
        raise ValueError("Sail build inputs changed during comparison")
    if any(digest(path) != sha for path, sha in tool_artifacts.items()):
        raise ValueError("Verilator inputs changed during comparison")
    if any(digest(ROOT / name) != sha for name, sha in sources.items()):
        raise ValueError("tracked RTL or harness sources changed during comparison")
    report = {
        "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "sources": sources,
        "matched_model_sources": model_source_count,
        "model_build_receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(),
        "historical_model_acceptance": receipt.get("full_model_acceptance"),
        "model_artifacts": {path.relative_to(build).as_posix(): sha for path, sha in model_artifacts.items()},
        "sail": receipt["identity"]["tools"]["sail"],
        "fixture_sha256": digest(Path(fixture_args[0])),
        "verilator": {
            "version": version,
            "archive_sha256": tool_artifacts[args.verilator_archive],
            "driver_sha256": tool_artifacts[verilator],
            "executable_sha256": tool_artifacts[verilator.with_name("verilator_bin")],
        },
        "verdicts": verdicts,
    }
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Q49c: baseline and all four compiled controls passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-receipt", type=Path, required=True)
    parser.add_argument("--sail-include", type=Path, required=True)
    parser.add_argument("--verilator", type=Path, required=True)
    parser.add_argument("--verilator-archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    try:
        run(parser.parse_args())
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Q49c: {error}\n")
