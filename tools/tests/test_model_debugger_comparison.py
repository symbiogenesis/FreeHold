# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the focused build comparison in the snapshot workflow."""

import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch

from ci import model_debugger_comparison as comparison
from tests.harness import TOOLS, Case, ensure
from vos import differential, env, simulator_build, trace


def refuses(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except ValueError as error:
        ensure(reason in str(error), str(error))
    else:
        raise AssertionError(f"expected refusal: {reason}")


def fixture(*, gdb: bool) -> dict[str, Any]:
    folder = "/default" if gdb else "/no-gdb"
    configure = ["cmake", "-B", folder, "-DVOS_MODEL_GDB=" + ("ON" if gdb else "OFF")]
    if gdb:
        configure.append("-DFETCHCONTENT_SOURCE_DIR_ASIO=/source/asio")
    files = ["/model/c_emulator/riscv_sim.cpp"]
    if gdb:
        files.extend(["/model/c_emulator/gdb/gdbserver.cpp", "/source/include/asio/version.hpp"])
    return {
        "gdb": gdb, "build_root": folder, "configured_producers": {}, "identity": {"sail": "sail"},
        "native_inputs": {"population": files, "environment": {}, "tools": {}},
        "stages": {"configure": {"seconds": 0.5, "argv": configure},
                   "target-build": {"seconds": 20.0, "argv": ["cmake", "--build", folder, "-j", "2"]}},
        "artifacts": {simulator_build.CONFIG_SCHEMA: "schema"},
    }


def paired_builds() -> None:
    expected = comparison.workload(fixture(gdb=True), gdb=True)
    off = fixture(gdb=False)
    ensure(comparison.workload(off, gdb=False) == expected, "intended differences were not normalized")
    refuses(lambda: comparison.workload(off, gdb=True), "debugger selection")
    off["native_inputs"]["population"].append("/include/asio.hpp")
    refuses(lambda: comparison.workload(off, gdb=False), "native Asio")
    off = fixture(gdb=False)
    off["stages"]["configure"]["argv"].append("-DFETCHCONTENT_SOURCE_DIR_ASIO=/source/asio")
    refuses(lambda: comparison.workload(off, gdb=False), "Asio dependency")
    off = fixture(gdb=False)
    off["stages"]["target-build"]["seconds"] = float("nan")
    refuses(lambda: comparison.workload(off, gdb=False), "timing")
    off = fixture(gdb=False)
    off["stages"]["target-build"]["argv"][-1] = "1"
    ensure(comparison.workload(off, gdb=False) != expected, "worker count drift hidden")
    off = fixture(gdb=False)
    off["identity"]["sail"] = "changed"
    ensure(comparison.workload(off, gdb=False) != expected, "producer drift hidden")


def checked_outputs() -> None:
    output = "I 0 0000000080000000 00000013\nSUCCESS\n"
    digest = trace.commit_digest(output.splitlines())
    member = differential.Member("fixture", "fixture.s", 1, 1, digest.short_digest())

    def observe(text: str, code: int = 0) -> str:
        return comparison.check_trace(member, subprocess.CompletedProcess([], code, text, ""))

    ensure(observe(output) == digest.hexdigest(), "observed trace digest differs")
    refuses(lambda: observe(output, 1), "completion")
    refuses(lambda: observe(output.replace("13", "33")), "commit trace")
    refuses(lambda: observe("SUCCESS\n"), "commit trace")
    refuses(lambda: observe(output + "SUCCESS\n"), "completion")


def snapshot_join() -> None:
    with TemporaryDirectory() as name, patch.dict(os.environ, {"VOS_BUILD_DIR": name}):
        root = Path(name)
        e = env.Environment(TOOLS.parent, TOOLS.parent / "model", root, root, "",
                            cpus=1, mem_available_mib=1024, jobs=1, test_jobs=1)
        e.simulator.parent.mkdir()
        e.simulator.write_bytes(b"snapshot")
        for label in comparison.MODES:
            folder = root / label
            binary = folder / "build" / simulator_build.ARTIFACT
            binary.parent.mkdir(parents=True)
            binary.write_bytes(label.encode())
            (folder / "simulator-build.json").write_bytes(b"fixture")
        with (patch.object(simulator_build, "build", return_value=0) as build,
              patch.object(simulator_build, "read", side_effect=[fixture(gdb=True), fixture(gdb=False)]),
              patch.object(comparison, "replay", side_effect=[{"isa": "a"}, {"isa": "a"}, {"isa": "b"}]),
              patch.object(subprocess, "check_output", return_value=b"<architecture>riscv:rv64</architecture>")):
            refuses(lambda: comparison.compare(e, root, {}), "no-gdb outputs differ")
            ensure(build.call_count == 2, "comparison omitted one focused build")
            build.assert_any_call(e, root / "default")
            build.assert_any_call(e, root / "no-gdb", gdb=False)


def cases() -> list[Case]:
    return [Case("equivalent-focused-builds", paired_builds),
            Case("manifest-bound-output", checked_outputs),
            Case("snapshot-output-mismatch", snapshot_join)]
