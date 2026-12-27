#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hosted comparison of the retired model formatter with the standalone release."""

import json
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

from ci import model_hooks, paired_benchmark  # noqa: E402 (standalone comparison)
from vos import pyversion, receipts  # noqa: E402 (standalone comparison)

PRETTIER_VERSION = "3.10.3"
PRETTIER_SHA256 = "ffa3b7561988ecf005bf73684c2a04364470f11c8c12834224bc8915d797467c"


def baseline(directory: Path) -> list[str]:
    archive = directory / "prettier.tgz"
    receipts.download(f"https://registry.npmjs.org/prettier/-/prettier-{PRETTIER_VERSION}.tgz",
                      archive, PRETTIER_SHA256)
    with tarfile.open(archive, "r:gz") as bundle:
        bundle.extractall(directory, filter="data")
    node = subprocess.check_output(["sh", str(TOOLS / "wasm-oracle/node.sh"), "-p", "process.execPath"],
                                   env=os.environ | {"NODE_TOOLCHAIN_ROOT": str(directory / "node")},
                                   timeout=240, text=True).strip()
    return [node, str(directory / "package/bin/prettier.cjs")]


def controls(directory: Path, commands: dict[str, list[str]]) -> None:
    fixtures = {
        "notes.md": ("# Title   \n\n*      hello\n", "# Title\n\n-      hello\n"),
        "hook.yaml": ("key:   [ 3,1,4 ] # keep\n", "key: [3, 1, 4] # keep\n"),
        "profile.json": ('{\n// keep\n "a" : [3 ,4] }\n', '{\n  // keep\n  "a": [3, 4]\n}\n'),
    }
    for engine, command in commands.items():
        for name, (original, expected) in fixtures.items():
            path = directory / name
            path.write_bytes(original.encode())
            if subprocess.run([*command, "--check", str(path)], check=False, timeout=30).returncode != 1:
                raise ValueError(f"{engine} missed a formatting refusal for {name}")
            subprocess.run([*command, "--write", str(path)], check=True, timeout=30)
            if path.read_bytes() != expected.encode():
                raise ValueError(f"{engine} changed the reviewed formatting or comments for {name}")
            subprocess.run([*command, "--check", str(path)], check=True, timeout=30)
        broken = directory / "broken.json"
        broken.write_bytes(b'{"key":')
        refusal = subprocess.run([*command, "--write", str(broken)], check=False, timeout=30)
        if not refusal.returncode or broken.read_bytes() != b'{"key":':
            raise ValueError(f"{engine} accepted or changed malformed JSON")


def main() -> int:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("Formatter timing runs only on GitHub Actions")
    root = TOOLS.parent
    pyversion.require_supported(root)
    revision = os.environ["TESTED_REVISION"]
    paired_benchmark.verify_unchanged_checkout(root, revision)
    files = subprocess.check_output(["git", "ls-files", "-z", "--", "model",
                                     ":(exclude)model/dependencies/**"], text=True, timeout=30)
    paths = [name for name in files.split("\0") if Path(name).suffix in
             {".md", ".markdown", ".json", ".jsonc", ".yaml", ".yml"}]
    if not {".md", ".yaml", ".json"} <= {Path(name).suffix for name in paths}:
        raise ValueError("incomplete model formatter population")
    with tempfile.TemporaryDirectory() as name:
        directory = Path(name)
        commands = {"baseline": baseline(directory),
                    "candidate": [str(model_hooks.install()), "--threads=1", "--no-ignore",
                                  "--disable-nested-config", "--config", str(TOOLS / "ci/model-oxfmt.json")]}
        controls(directory, commands)
        samples: dict[str, list[float]] = {key: [] for key in commands}
        for iteration in range(6):
            for key in paired_benchmark.paired_order(iteration):
                start = time.perf_counter()
                subprocess.run([*commands[key], "--check", *paths], cwd=root, check=True,
                               capture_output=True, timeout=90)
                samples[key].append(time.perf_counter() - start)
    paired_benchmark.verify_unchanged_checkout(root, revision)
    print(json.dumps({"revision": revision, "architecture": platform.machine(), "python": sys.version,
                      "command": sys.orig_argv, "workers": 1, "files": paths,
                      "baseline": PRETTIER_VERSION, "candidate": model_hooks.OXFMT_VERSION,
                      "seconds": samples}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
