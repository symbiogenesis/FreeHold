# SPDX-License-Identifier: Apache-2.0
# Adapted for FreeHold from ArenaPlan. See [provenance](../../../THIRD-PARTY.md#optional-static-memory-research-tools).
"""Build the checked TFLite Micro demonstration in the selected guest directory."""

import hashlib
import json
import subprocess
from pathlib import Path

from vos.arenaplan_pin import BRIDGES
from vos.jsonutil import unique_object
from vos.receipts import download


def tflm_demo(*, output: Path) -> dict[str, object]:
    root = Path(__file__).resolve().parents[3] / BRIDGES
    metadata = json.loads((root / "interfaces.json").read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    pin = metadata["tflite_micro"]
    output.mkdir(parents=True, exist_ok=True)
    base = f"https://raw.githubusercontent.com/tensorflow/tflite-micro/{pin['commit']}/"
    entries = [{"path": "LICENSE", "sha256": pin["license_sha256"]}, *pin["headers"]]
    for entry in entries:
        relative = Path(entry["path"])
        target = (output / "upstream" / relative).resolve()
        if relative.is_absolute() or not target.is_relative_to(output / "upstream"):
            raise ValueError("upstream manifest path escapes output")
        download(base + relative.as_posix(), target, entry["sha256"])
    executable = output / "tflm-demo"
    source = root / "tflm_demo.cpp"
    command = ["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
               "-I", str(output / "upstream"), str(source), "-o", str(executable)]
    compiled = subprocess.run(command, cwd=output, capture_output=True, text=True,
                              check=False, timeout=60)
    (output / "compile.log").write_text(compiled.stdout + compiled.stderr,
                                        encoding="utf-8", newline="")
    if compiled.returncode:
        raise ValueError(f"TFLM compilation failed: {compiled.stderr.strip()}")
    executed = subprocess.run([str(executable)], cwd=output, capture_output=True,
                              text=True, check=False, timeout=15)
    (output / "run.log").write_text(executed.stdout + executed.stderr,
                                    encoding="utf-8", newline="")
    if executed.returncode:
        raise ValueError(f"TFLM demo failed: {executed.stderr.strip()}")
    return {"status": "passed", "upstream_commit": pin["commit"],
            "boundary": "compiled MicroMemoryPlanner subclass; no model inference run",
            "output": executed.stdout.strip(),
            "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "authored_sources_sha256": {
                path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in [source, source.with_name("tflm_checked_plan.h"),
                             source.with_name("interfaces.json")]},
            "executable_sha256": hashlib.sha256(executable.read_bytes()).hexdigest()}
