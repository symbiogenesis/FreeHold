# SPDX-License-Identifier: Apache-2.0
"""A shared simulator needs the complete producer reading and independently matching consumer inputs."""

import os
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.test_simulator_build import _inputs, fixture
from vos import receipts, shared_simulator, simulator_build, toolenv


def _shared() -> None:
    with tempfile.TemporaryDirectory(prefix="shared-simulator-") as directory:
        base = Path(directory).resolve()
        producer, consumer = base / "source", base / "consumer"
        simulator, path, original = fixture(producer)
        receipts.write(path, original)
        shutil.copytree(producer / "model", consumer / "model")
        before = os.pathsep.join(["first", str(consumer / "bin"), str(consumer / "binary"), "last"])
        during = os.pathsep.join(["first", str(producer / "bin"), str(consumer / "binary"), "last"])

        def verify(record: object, build: Path, model: Path) -> None:
            ensure(record == original["native_inputs"] and build == path.parent / "build"
                   and model == producer / "model" and os.environ["PATH"] == during,
                   "only the exact Python environment entry changes during native verification")

        def refused(reason: str) -> None:
            try:
                shared_simulator.read(consumer, simulator, path, producer)
            except ValueError as error:
                ensure(reason in str(error) and os.environ["PATH"] == before, str(error))
            else:
                raise AssertionError("accepted drift in a shared simulator")

        with (patch.dict(os.environ, {"PATH": before}),
              patch.object(toolenv, "environment", side_effect=lambda checkout, _platform: checkout),
              patch.object(receipts, "inputs", side_effect=_inputs),
              patch.object(simulator_build.rocqterm, "generator_identity", return_value={"fixture": True}),
              patch.object(simulator_build.native_build, "verify", side_effect=verify) as reading):
            ensure(shared_simulator.read(consumer, simulator, path, producer) == original
                   and os.environ["PATH"] == before and reading.call_count == 1,
                   "shared simulator requires a complete reading and restores the consumer PATH")
            other = consumer / "model/extra.sail"
            other.write_bytes(b"new input")
            refused("consumer model")
            other.unlink()
            (consumer / "model/config/verifiedos.json").write_bytes(b"changed")
            with patch.object(receipts, "inputs", return_value=original["identity"]["model_inputs"]):
                refused("consumer model")
            simulator.write_bytes(b"different binary")
            refused("recorded build artifact")


def cases() -> list[Case]:
    return [Case("focused simulator requires both producer and consumer", _shared)]
