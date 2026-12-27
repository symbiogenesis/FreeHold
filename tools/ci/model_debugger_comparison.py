#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hosted comparison of fresh focused simulator builds after a successful model snapshot."""

import math
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vos import block_persistence, differential, env, receipts, simulator_build, trace

MODES = ("default", "no-gdb")
MEMBERS = ("base-integer", "base-memory")


def workload(record: dict[str, Any], *, gdb: bool) -> dict[str, Any]:
    """Compare already verified receipts, allowing only the intended configure differences."""
    if record["gdb"] is not gdb:
        raise ValueError("wrong debugger selection")
    native = record["native_inputs"]
    files = native["population"]
    asio_headers = [name for name in files if "/asio/" in name or name.endswith("/asio.hpp")]
    debugger = [name for name in files if "/c_emulator/gdb/" in name]
    if bool(asio_headers) != gdb or bool(debugger) != gdb:
        raise ValueError("native Asio or debugger inputs disagree with selected mode")
    normalized: dict[str, Any] = {}
    for name in ("configure", "target-build"):
        stage = record["stages"][name]
        seconds = stage["seconds"]
        if type(seconds) not in (float, int) or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError(f"invalid {name} timing")
        args = [arg if arg != record["build_root"] else "<build>" for arg in stage["argv"]]
        if name == "configure":
            asio = [arg for arg in args if arg.startswith("-DFETCHCONTENT_SOURCE_DIR_ASIO=")]
            if len(asio) != int(gdb):
                raise ValueError("wrong Asio dependency selection")
            args = [arg for arg in args if arg not in asio and not arg.startswith("-DVOS_MODEL_GDB=")]
        normalized[name] = args
    return {**normalized, "identity": record["identity"], "configured": record["configured_producers"],
            "environment": native["environment"], "tools": native["tools"],
            "schema": record["artifacts"][simulator_build.CONFIG_SCHEMA]}


def check_trace(member: differential.Member, process: subprocess.CompletedProcess[str]) -> str:
    output = process.stdout + process.stderr
    observed = trace.commit_digest(output.splitlines())
    if (not block_persistence.htif_verdict(output, process.returncode, None)
            or not observed.records or observed.records != member.records
            or observed.short_digest() != member.digest):
        raise ValueError(f"{member.name} completion or commit trace disagrees with manifest")
    return observed.hexdigest()


def replay(e: env.Environment, folder: Path, simulator: Path,
           images: list[tuple[differential.Member, Path]]) -> dict[str, str]:
    command = [str(simulator), "--config", str(e.profile)]
    result: dict[str, str] = {}
    for flag in ("--print-device-tree", "--print-isa-string"):
        data = subprocess.check_output([*command, flag], timeout=60)
        if not data.strip():
            raise ValueError(f"empty simulator output for {flag}")
        result[flag] = receipts.digest_bytes(data)
    for member, elf in images:
        terminal = folder / f"{member.name}.terminal"
        done = subprocess.run([*command, "--trace-commit", "--terminal-log", str(terminal),
                               "--inst-limit", "1000000", str(elf)], capture_output=True,
                              text=True, timeout=90, check=False)
        result[member.name] = check_trace(member, done)
        if terminal.read_bytes():
            raise ValueError(f"unexpected terminal output for {member.name}")
    return result


def compare(e: env.Environment, root: Path, report: dict[str, Any]) -> None:
    corpus = differential.load(e.root)
    images: list[tuple[differential.Member, Path]] = []
    for name in MEMBERS:
        member, = (item for item in corpus.members if item.name == name)
        images.append((member, differential.assemble(corpus, member, root)))
    report["images"] = {member.name: receipts.digest(elf) for member, elf in images}
    report["manifest_sha256"] = receipts.digest(corpus.directory / differential.MANIFEST)
    reference = replay(e, root, e.simulator, images)
    report["snapshot"] = {"sha256": receipts.digest(e.simulator), "outputs": reference}
    baseline = None
    for mode in MODES:
        folder = root / mode
        gdb = mode == "default"
        status = (simulator_build.build(e, folder) if gdb
                  else simulator_build.build(e, folder, gdb=False))
        if status:
            raise ValueError(f"{mode} build failed")
        simulator = folder / "build" / simulator_build.ARTIFACT
        receipt = folder / "simulator-build.json"
        record: dict[str, Any] = simulator_build.read(e.root, simulator, receipt)
        selected = workload(record, gdb=gdb)
        if baseline is None:
            baseline = selected
            xml = subprocess.check_output([str(simulator), "--config", str(e.profile),
                                           "--print-gdb-target-xml"], timeout=60)
            if b"<architecture>riscv:rv64</architecture>" not in xml:
                raise ValueError("default build lacks the RV64 debugger target")
            report["target_xml_sha256"] = receipts.digest_bytes(xml)
        elif selected != baseline:
            raise ValueError("focused build inputs, producers, schema or work differ")
        outputs = replay(e, folder, simulator, images)
        if outputs != reference:
            raise ValueError(f"{mode} outputs differ from the full snapshot")
        report[mode] = {"outputs": outputs, "receipt_sha256": receipts.digest(receipt),
                        "bytes": simulator.stat().st_size, "sha256": receipts.digest(simulator),
                        "seconds": {name: stage["seconds"] for name, stage in record["stages"].items()}}
    if report["images"] != {member.name: receipts.digest(elf) for member, elf in images}:
        raise ValueError("replay image changed")


def main() -> None:
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("CCACHE_DISABLE") != "1" or os.environ.get("VOS_SAIL_CACHE_DIR", "") != ""):
        raise ValueError("comparison requires hosted main with both compilation caches disabled")
    e = env.load()
    env.pinned_z3()
    revision = os.environ["TESTED_REVISION"]
    if not e.model_offline or subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=e.root, text=True).strip() != revision:
        raise ValueError("comparison requires the offline snapshot checkout")
    root = e.lane_root / "debugger-comparison"
    root.mkdir()
    report: dict[str, Any] = {"schema": "freehold-debugger-comparison/1", "passed": False,
                              "revision": revision, "architecture": platform.machine(),
                              "jobs": e.jobs, "order": MODES, "run_id": os.environ["GITHUB_RUN_ID"],
                              "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}
    try:
        compare(e, root, report)
        report["passed"] = True
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        receipts.write(root / "results.json", report)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as stream:
        print("## Focused simulator comparison\n", file=stream)
        print("One fresh build per mode with shared offline inputs and compilation caches disabled. "
              "Both matched the full snapshot's ISA, device tree and corpus traces.\n", file=stream)
        print("| Mode | Configure (s) | Target build (s) | Executable bytes |\n"
              "| --- | ---: | ---: | ---: |", file=stream)
        for mode in MODES:
            seconds = report[mode]["seconds"]
            print(f"| {mode} | {seconds['configure']:.3f} | {seconds['target-build']:.3f} | "
                  f"{report[mode]['bytes']} |", file=stream)


if __name__ == "__main__":
    main()
