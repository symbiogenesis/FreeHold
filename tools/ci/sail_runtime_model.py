#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the packaged emulator to a full build using the pinned Sail bulk runtime."""

import hashlib
import json
import os
import platform
import re
import selectors
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ci import model_debugger_comparison as debugger
from ci import sail_runtime_qualification as runtime
from vos import boot, differential, env, native_build, receipts, simulator_build
from vos.cli import model
from vos.jsonutil import unique_object


def readers(build: Path, *, bulk: bool) -> dict[str, list[str]]:
    """The signature writer still uses scalar reads in both emulator objects."""
    selected: dict[str, list[str]] = {}
    for name in ("riscv_sim.cpp.o", "memory_dump.cpp.o"):
        obj, = build.rglob(name)
        symbols = subprocess.check_output(["nm", "-u", str(obj)], text=True, timeout=30)
        if name == "memory_dump.cpp.o":
            runtime.check_reader(symbols, bulk=bulk)
        references = runtime.reader_symbols(symbols)
        if name == "riscv_sim.cpp.o" and references != (["read_mem", "read_mem_bytes"] if bulk else ["read_mem"]):
            raise ValueError(f"unexpected memory readers in {obj}: {references}")
        selected[name] = references
    return selected


def suite(build: Path) -> list[str]:
    output = subprocess.check_output(["ctest", "--test-dir", str(build), "--show-only=json-v1"],
                                     text=True, timeout=60)
    tests = json.loads(output, object_pairs_hook=unique_object)["tests"]
    names: set[str] = set()
    for test in tests:
        name = test["name"]
        if (not isinstance(name, str) or not name or name in names
                or any(prop["name"] == "DISABLED" and prop["value"] for prop in test["properties"])):
            raise ValueError("the comparison requires uniquely named active CTest cases")
        names.add(name)
    if "memory_dump" not in names:
        raise ValueError("the comparison requires the active dump control and full CTest suite")
    return sorted(names)


def dump(command: list[str], directory: Path, sizes: dict[str, int],
         log: Path) -> dict[str, dict[str, str | int]]:
    """Drain one FIFO per region so the full profile fits on a hosted runner."""
    if sys.platform != "linux":
        raise ValueError("the dump comparison requires a Linux runner")
    directory.mkdir()
    totals = dict.fromkeys(sizes, 0)
    hashes = {name: hashlib.sha256() for name in sizes}
    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        for name in sizes:
            pipe = directory / name
            os.mkfifo(pipe, 0o600)
            # Keep a writer open until process completion. An unopened region
            # must neither produce a premature EOF nor hang on a failed run.
            fd = os.open(pipe, os.O_RDWR | os.O_NONBLOCK)
            stack.callback(os.close, fd)
            selector.register(fd, selectors.EVENT_READ, name)
        output = stack.enter_context(log.open("wb"))
        deadline = time.monotonic() + 600
        with subprocess.Popen([*command, "--dump-memory", str(directory / "dump")],
                              stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL) as process:
            try:
                while True:
                    if time.monotonic() > deadline:
                        raise TimeoutError("emulator dump did not complete")
                    exited = process.poll() is not None
                    ready = selector.select(0 if exited else 0.1)
                    if exited and not ready:
                        break
                    for key, _ in ready:
                        name = key.data
                        data = os.read(key.fd, 1024 * 1024)
                        totals[name] += len(data)
                        if totals[name] > sizes[name]:
                            raise ValueError(f"excess dump bytes for {name}")
                        hashes[name].update(data)
            finally:
                if process.poll() is None:
                    process.kill()
            if process.returncode:
                raise ValueError(f"emulator dump failed with exit {process.returncode}")
    if (totals != sizes or {p.name for p in directory.iterdir()} != set(sizes)
            or any(not p.is_fifo() for p in directory.iterdir())):
        raise ValueError("missing or unexpected memory dump data")
    return {name: {"bytes": totals[name], "sha256": digest.hexdigest()} for name, digest in hashes.items()}


def observe(e: env.Environment, root: Path, label: str, simulator: Path,
            images: list[tuple[differential.Member, Path]]) -> dict[str, Any]:
    folder = root / label
    folder.mkdir()
    outputs: dict[str, Any] = debugger.replay(e, folder, simulator, images)
    member, elf = next(pair for pair in images if pair[0].name == "base-memory")
    sizes = {f"dump.{region.base:#x}.bin": region.size for region in boot.regions(e.profile)}
    terminal = folder / "dump.terminal"
    command = [str(simulator), "--config", str(e.profile), "--trace-commit", "--terminal-log",
               str(terminal), "--inst-limit", "1000000", str(elf)]
    log = root / f"{label}-dump.log"
    outputs["dump"] = dump(command, folder / "memory", sizes, log)
    text = log.read_text(encoding="utf-8")
    if (terminal.read_bytes() or re.search(r"(?:Cannot create|Could not (?:write|close)) memory dump", text)
            or debugger.check_trace(member, subprocess.CompletedProcess(command, 0, text, "")) != outputs[member.name]):
        raise ValueError(f"{label} dump changed the trace, terminal or diagnostic verdict")
    return outputs


def compare(e: env.Environment, root: Path, snapshot: Path, report: dict[str, Any]) -> None:
    archive = root / "sail.tar.gz"
    receipts.download(runtime.CODELOAD + runtime.CANDIDATE, archive, runtime.ARCHIVES[runtime.CANDIDATE])
    source = runtime.extract(archive, root / "source")
    build = root / "build"
    log = root / "candidate-build.log"
    options = ["-DVOS_BULK_RUNTIME=" + str(source)]
    binary = snapshot / "sail_riscv_sim"
    production = model.verified_build(e)
    if (production.get("extra_options") != [] or receipts.digest(binary) != receipts.digest(e.simulator)
            or receipts.digest(snapshot / "model-build.json") != receipts.digest(e.log("model-build").with_suffix(".json"))):
        raise ValueError("packaged emulator or receipt differs from the production build")
    report.update(snapshot_sha256=receipts.digest(binary),
                  snapshot_archive_sha256=receipts.digest(snapshot.with_suffix(".tar.gz")),
                  snapshot_readers=readers(e.build_dir, bulk=False), tests=suite(e.build_dir))
    with env.hold_lock(build, "bulk runtime comparison"):
        model._seed_tree(e, build)
        # Use the full production stages and private outputs. Do not publish
        # candidate memos, a separately usable snapshot or a production receipt.
        if model._build_locked(e, build, log, options):
            raise ValueError("bulk runtime model build or CTest failed")
        record = json.loads(log.with_suffix(".json").read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        report["candidate_build"] = record
        if (record["schema"] != 1 or record["exit_code"] != 0 or suite(build) != report["tests"]
                or record["identity"] != production["identity"] or record["extra_options"] != options
                or record["stages"] != {"configure": 0, "build": 0, "ctest": 0}
                or record["log_sha256"] != receipts.digest(log)
                or record["artifacts"] != model.build_artifacts(build, e.model)
                or receipts.digest(build / model.SCHEMA) != receipts.digest(e.build_dir / model.SCHEMA)):
            raise ValueError("bulk build differs in inputs, tests, stages, artifacts or generated schema")
        native = record["native_inputs"]
        for filename in ("rts.c", "rts.h"):
            path = source / "lib" / filename
            if native["files"].get(str(path)) != receipts.digest(path):
                raise ValueError(f"bulk model did not consume the pinned {filename}")
        candidate = build / simulator_build.ARTIFACT
        report.update(candidate_readers=readers(build, bulk=True), schema_sha256=receipts.digest(build / model.SCHEMA),
                      candidate_simulator_sha256=receipts.digest(candidate))
        corpus = differential.load(e.root)
        images = [(member, differential.assemble(corpus, member, root))
                  for member in corpus.members if member.name in debugger.MEMBERS]
        if sorted(member.name for member, _ in images) != sorted(debugger.MEMBERS):
            raise ValueError("incomplete comparison corpus")
        report["images"] = {member.name: receipts.digest(elf) for member, elf in images}
        report["outputs"] = observe(e, root, "scalar", binary, images)
        report["candidate_outputs"] = observe(e, root, "bulk", candidate, images)
        if report["candidate_outputs"] != report["outputs"]:
            raise ValueError("bulk model outputs differ from the packaged scalar emulator")
        native_build.verify(native, build, e.model)
        if (report["snapshot_sha256"] != receipts.digest(binary)
                or report["candidate_simulator_sha256"] != receipts.digest(candidate)
                or report["images"] != {m.name: receipts.digest(p) for m, p in images}
                or model.build_identity(e) != production["identity"]):
            raise ValueError("comparison inputs changed during replay")


def main() -> None:
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("CCACHE_DISABLE") != "1" or os.environ.get("VOS_SAIL_CACHE_DIR") != ""):
        raise ValueError("comparison requires hosted main with both compilation caches disabled")
    e = env.load()
    env.pinned_z3()
    revision = os.environ["TESTED_REVISION"]
    if not e.model_offline or subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=e.root, text=True).strip() != revision:
        raise ValueError("comparison requires the offline snapshot checkout")
    root = e.lane_root / "bulk-comparison"
    root.mkdir()
    report: dict[str, Any] = {
        "schema": "freehold-bulk-model-comparison/1", "passed": False,
        "revision": revision, "architecture": platform.machine(), "jobs": e.jobs,
        "candidate_revision": runtime.CANDIDATE, "candidate_sha256": runtime.ARCHIVES[runtime.CANDIDATE],
        "run_id": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
    }
    try:
        compare(e, root, Path(os.environ["RUNNER_TEMP"]) / "model-snapshot", report)
        report["passed"] = True
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        receipts.write(root / "results.json", report)


if __name__ == "__main__":
    main()
