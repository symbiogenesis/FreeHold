# SPDX-License-Identifier: Apache-2.0
"""Small controls for the isolated bulk-runtime model build and dump replay."""

import hashlib
import json
import os
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ci import sail_runtime_model as comparison
from tests.harness import TOOLS, Case, ensure
from tests.test_sail_runtime_qualification import refuses
from vos import env, receipts, simulator_build
from vos.cli import model


def reader_selection() -> None:
    with TemporaryDirectory() as temp:
        root = Path(temp)
        for name in ("memory_dump.cpp.o", "riscv_sim.cpp.o"):
            (root / name).touch()
        scalar = "   U read_mem\n"
        bulk = "   U read_mem_bytes\n"
        with patch.object(subprocess, "check_output", side_effect=[scalar, scalar, scalar + bulk, bulk]):
            comparison.readers(root, bulk=False)
            comparison.readers(root, bulk=True)
        for selection, symbols in ((True, scalar), (True, bulk), (False, scalar + bulk)):
            with patch.object(subprocess, "check_output", return_value=symbols):
                refuses(lambda selection=selection: comparison.readers(root, bulk=selection),
                        "unexpected memory readers")
        with patch.object(subprocess, "check_output", side_effect=[scalar + bulk, scalar]):
            refuses(lambda: comparison.readers(root, bulk=True), "only read_mem_bytes")


def dump_streams() -> None:
    if sys.platform != "linux":
        return
    with TemporaryDirectory() as temp:
        root = Path(temp)
        log = root / "test.log"
        sizes = {"dump.0x100.bin": 131073, "dump.0x400.bin": 7}
        writer = """
from pathlib import Path
import sys

prefix = sys.argv[-1]
Path(prefix + '.0x400.bin').write_bytes(bytes(7))
Path(prefix + '.0x100.bin').write_bytes(b'a' * int(sys.argv[1]))
"""
        command = [sys.executable, "-c", writer]
        actual = comparison.dump([*command, "131073"], root / "good", sizes, log)
        ensure(actual == {"dump.0x100.bin": {"bytes": 131073, "sha256": hashlib.sha256(b"a" * 131073).hexdigest()},
                          "dump.0x400.bin": {"bytes": 7, "sha256": hashlib.sha256(bytes(7)).hexdigest()}},
               "every byte must reach the correct region digest")
        refuses(lambda: comparison.dump([*command, "131072"], root / "short", sizes, log), "missing")
        refuses(lambda: comparison.dump([*command, "131074"], root / "long", sizes, log), "excess")
        refuses(lambda: comparison.dump([sys.executable, "-c", "pass"], root / "absent", sizes, log), "missing")
        refuses(lambda: comparison.dump([sys.executable, "-c", "raise SystemExit(1)"],
                                         root / "bad", sizes, log), "exit 1")


def suite_selection() -> None:
    with patch.object(subprocess, "check_output") as ctest:
        case = {"name": "memory_dump", "properties": []}
        ctest.return_value = json.dumps({"tests": [case]})
        ensure(comparison.suite(TOOLS) == ["memory_dump"], "the dump control is active")
        ctest.return_value = json.dumps({"tests": []})
        refuses(lambda: comparison.suite(TOOLS), "active dump control")
        ctest.return_value = json.dumps({"tests": [case, case]})
        refuses(lambda: comparison.suite(TOOLS), "uniquely named")
        case["properties"] = [{"name": "DISABLED", "value": True}]
        ctest.return_value = json.dumps({"tests": [case]})
        refuses(lambda: comparison.suite(TOOLS), "active CTest")


def replay_join() -> None:
    with TemporaryDirectory() as temp, ExitStack() as mocks:
        root = Path(temp)
        mocks.enter_context(patch.dict(os.environ, {"VOS_BUILD_DIR": str(root / "production")}))
        e = env.Environment(TOOLS.parent, TOOLS.parent / "model", root, root, "", 1, 4096, 1, 1)
        snapshot = root / "snapshot"
        snapshot.mkdir()
        snapshot.with_suffix(".tar.gz").write_bytes(b"archive")
        build = root / "build"
        candidate = build / simulator_build.ARTIFACT
        library = root / "source/lib"
        library.mkdir(parents=True)
        runtime_files = {}
        for name in ("rts.c", "rts.h"):
            file = library / name
            file.write_bytes(b"candidate")
            runtime_files[str(file)] = receipts.digest(file)
        for path in (candidate, e.simulator):
            path.parent.mkdir(parents=True)
            (path.parents[1] / model.SCHEMA).write_bytes(b"schema")
            path.write_bytes(b"binary")
        (snapshot / "sail_riscv_sim").write_bytes(b"binary")
        for folder in (snapshot, e.log("model-build").parent):
            (folder / "model-build.json").write_bytes(b"receipt")
        identity = {"inputs": {"model": "source"}}
        (root / "candidate-build.log").write_bytes(b"log")
        receipts.write(root / "candidate-build.json", {
            "schema": 1, "exit_code": 0, "identity": identity,
            "extra_options": ["-DVOS_BULK_RUNTIME=" + str(library.parent)],
            "stages": {"configure": 0, "build": 0, "ctest": 0}, "native_inputs": {"files": runtime_files},
            "artifacts": {}, "log_sha256": receipts.digest(root / "candidate-build.log")})
        mocks.enter_context(patch.object(receipts, "download"))
        mocks.enter_context(patch.object(comparison.runtime, "extract", return_value=library.parent))
        mocks.enter_context(patch.object(comparison, "readers", return_value={}))
        tests = mocks.enter_context(patch.object(comparison, "suite", return_value=["memory_dump"]))
        mocks.enter_context(patch.object(model, "build_identity", return_value=identity))
        mocks.enter_context(patch.object(comparison.native_build, "verify"))
        mocks.enter_context(patch.object(model, "verified_build",
                                         return_value={"extra_options": [], "identity": identity}))
        mocks.enter_context(patch.object(model, "build_artifacts", return_value={}))
        mocks.enter_context(patch.object(env, "hold_lock"))
        mocks.enter_context(patch.object(model, "_seed_tree"))
        build_stage = mocks.enter_context(patch.object(model, "_build_locked", return_value=0))
        observations = mocks.enter_context(patch.object(comparison, "observe", return_value={"dump": "a"}))
        comparison.compare(e, root, snapshot, {})
        observations.side_effect = [{"dump": "a"}, {"dump": "b"}]
        refuses(lambda: comparison.compare(e, root, snapshot, {}), "outputs differ")
        build_stage.assert_called_with(e, build, root / "candidate-build.log",
                                       ["-DVOS_BULK_RUNTIME=" + str(library.parent)])
        tests.side_effect = [["memory_dump", "other"], ["memory_dump"]]
        refuses(lambda: comparison.compare(e, root, snapshot, {}), "tests, stages")
        tests.side_effect = None
        (library / "rts.h").write_bytes(b"changed")
        refuses(lambda: comparison.compare(e, root, snapshot, {}), "pinned rts.h")
        build_stage.return_value = 1
        refuses(lambda: comparison.compare(e, root, snapshot, {}), "build or CTest failed")
        (snapshot / "sail_riscv_sim").write_bytes(b"wrong")
        refuses(lambda: comparison.compare(e, root, snapshot, {}), "packaged emulator")


def cases() -> list[Case]:
    return [
        Case("selected-readers", reader_selection),
        Case("active-ctest-population", suite_selection),
        Case("bounded-linux-dump-streams", dump_streams),
        Case("production-join-and-refusals", replay_join),
    ]
