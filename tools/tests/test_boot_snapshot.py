# SPDX-License-Identifier: Apache-2.0
"""Small campaign snapshot fixtures exercise the handoff without executing a simulator."""

import platform
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from ci import boot_snapshot as boot
from tests.harness import Case, ensure
from vos import receipts

REVISION = "3" * 40
REPO = "https://github.com/example/repo"


def _refuses(action: Callable[[], object], detail: str) -> None:
    try:
        action()
    except ValueError as error:
        ensure(detail in str(error), f"expected {detail}, got {error}")
        return
    raise AssertionError(f"accepted {detail}")


def _campaign() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "model-snapshot"
        source.mkdir()
        simulator = source / "sail_riscv_sim"
        simulator.write_bytes(b"simulator")
        log = source / "model-build.log"
        log.write_bytes(b"full log")
        inputs = {"model/test": "1" * 64}
        receipt = source / "model-build.json"
        build = {"schema": 1, "exit_code": 0, "stages": dict.fromkeys(("configure", "build", "ctest"), 0),
                 "identity": {"inputs": inputs}, "log_sha256": receipts.digest(log),
                 "artifacts": {"c_emulator/sail_riscv_sim": receipts.digest(simulator)}}
        receipts.write(receipt, build)
        receipts.write(source / "system-libraries.json", {})
        archive = root / "model-snapshot.tar.gz"

        def pack() -> str:
            files = {p.name: receipts.digest(p) for p in source.iterdir() if p.name != "snapshot.json"}
            receipts.write(source / "snapshot.json", {
                "architecture": platform.machine(), "revision": REVISION,
                "run_url": REPO + "/actions/runs/123", "files": files,
            })
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.add(source, arcname=source.name)
            return receipts.digest(archive)

        def restore(expected: str, run: str = "123") -> Path:
            home = root / ("work-" + str(len(list(root.iterdir()))))
            boot.restore(archive, expected, root, home, REVISION, REPO, run)
            return home

        with (patch.object(receipts, "inputs", return_value=inputs) as model,
              patch.object(boot, "libraries") as libraries):
            digest = pack()
            home = restore(digest)
            libraries.assert_called_once_with(home / "model-snapshot")
            model.assert_called_once_with(root, "model")
            report = home / "build/boot-chain-target/report.json"
            identities = {str(home / "model-snapshot" / p.name): receipts.digest(p) for p in (simulator, receipt)}
            receipts.write(report, {"passed": True, "inputs_sha256": identities})
            boot.check_shard(report, digest)
            _refuses(lambda: boot.check_shard(report, "4" * 64), "another model")
            receipts.write(report, {"passed": True, "inputs_sha256": {}})
            _refuses(lambda: boot.check_shard(report, digest), "verified simulator")
            _refuses(lambda: restore("7" * 64), "producer")
            _refuses(lambda: restore(digest, "124"), "another campaign")
            model.return_value = {"model/test": "2" * 64}
            _refuses(lambda: restore(digest), "model sources")
            model.return_value = inputs
            simulator.write_bytes(b"replacement")
            _refuses(lambda: restore(pack()), "simulator differs")
            simulator.write_bytes(b"simulator")
            log.write_bytes(b"replacement")
            _refuses(lambda: restore(pack()), "log differs")
            receipts.write(receipt, build | {"stages": {"build": 0}})
            _refuses(lambda: restore(pack()), "complete model")
            libraries.assert_called_once()


def _libraries() -> None:
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        linked = []
        expected = {}
        for name in ("libc.so.6", "libgmp.so.10", "ld-linux-x86-64.so.2"):
            path = folder / name
            path.write_bytes(name.encode())
            # Fixture Linux paths are independent of the test runner's drive letter.
            linked.append(f"  /{name} (0x00)" if name.startswith("ld-") else f"{name} => /{name} (0x00)")
            expected[name] = {"sha256": receipts.digest(path)}
        receipts.write(folder / "system-libraries.json", expected)

        def local(value: str) -> Path:
            return folder / value.removeprefix("/")

        with (patch.object(boot, "Path", side_effect=local),
              patch.object(boot.subprocess, "check_output", return_value="\n".join(linked)) as loader):
            boot.libraries(folder)
            loader.return_value = "\n".join(linked[:-1])
            _refuses(lambda: boot.libraries(folder), "libraries differ")
            loader.return_value = "\n".join(linked)
            (folder / "libgmp.so.10").write_bytes(b"changed library")
            _refuses(lambda: boot.libraries(folder), "libraries differ")


def cases() -> list[Case]:
    return [Case("campaign accepts only the producer's model and bound shard", _campaign),
            Case("runner libraries match the packaged simulator", _libraries)]
