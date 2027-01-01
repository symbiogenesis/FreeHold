#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the same Linux model tools on the selected files or the full CI selection."""

import argparse
import os
import platform
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import override

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

from filelock import Timeout  # noqa: E402 (standalone locked environment)

from vos import pinned_binary, pyversion  # noqa: E402 (standalone locked environment)

OXFMT_VERSION = "0.85.0"
OXFMT_REVISION = "986827e17eb0e6e16d42c7a26da177e85f7f8f6c"


class Oxfmt(pinned_binary.Asset):
    name = "Oxfmt"

    @property
    @override
    def executable(self) -> str:
        return f"oxfmt-{self.target}"


ASSETS = {
    "linux-arm64": Oxfmt("aarch64-unknown-linux-gnu",
                         "d51e86354030908abe1a59563574144b269de02f4bee189fea8eb4719b487ec5",
                         "e89688e50d7f19a12989f738bc510b9c5ac5855a340401779bf8f3503b95ee6e"),
    "linux-x64": Oxfmt("x86_64-unknown-linux-gnu",
                       "17867dd5314c0a804527665742a52676ab0145cea8f12a30a8cd19c328c6b7cb",
                       "b8dd10ea4e4c0502d0569ba35c8d05f081e1684ac6a1e14814f8cdb451521392"),
}


def install() -> Path:
    if sys.platform != "linux" or platform.machine() not in {"x86_64", "aarch64"}:
        raise ValueError("model hooks require Linux x86_64 or aarch64")
    return Oxfmt.install(ASSETS, version=OXFMT_VERSION, archive_prefix="oxfmt", nested=False,
                         base_url=f"https://github.com/oxc-project/oxc/releases/download/oxfmt_v{OXFMT_VERSION}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--all-files", action="store_true")
    selection.add_argument("--files", nargs="+")
    options = parser.parse_args(argv)
    try:
        root = TOOLS.parent
        pyversion.require_supported(root)
        binary = Path(sys.prefix) / "bin"
        child = os.environ | {"UV_PROJECT_ENVIRONMENT": sys.prefix, "MODEL_OXFMT": str(install()),
                              "PREK_HOME": str(binary.parent.parent / "prek"),
                              "PREK_UV_SOURCE": "none", "UV_PYTHON_DOWNLOADS": "never"}
        paths = ["--all-files"] if options.all_files else ["--files", *options.files]
        return subprocess.run([str(binary / "prek"), "run", "--config", "model/.pre-commit-config.yaml",
                               "--show-diff-on-failure", *paths], cwd=root, env=child,
                              check=False, timeout=1800).returncode
    except (KeyError, OSError, ValueError, tarfile.TarError, Timeout, subprocess.SubprocessError) as error:
        print(f"Model hooks failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
