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

OXFMT_VERSION = "0.84.0"
OXFMT_REVISION = "e1be2edae9940eec6a257c6ba3b77bc958c16376"


class Oxfmt(pinned_binary.Asset):
    name = "Oxfmt"

    @property
    @override
    def executable(self) -> str:
        return f"oxfmt-{self.target}"


ASSETS = {
    "linux-arm64": Oxfmt("aarch64-unknown-linux-gnu",
                         "b7d94cac8eaa08a7c2cb5ead923e468f04867355e1eb0fdf428cde39ab8d8143",
                         "0836fc6d26fb4a556fc609fad1bb4e62dc26acd758cbd663ea3813de4eac8b4d"),
    "linux-x64": Oxfmt("x86_64-unknown-linux-gnu",
                       "7e80198fcf4a3f93989615cea0d0d3f06987dd71595a676f9c92330571e44ade",
                       "ded9080807458cf2bc861011a4d881b5d5d3c61acf36d2678193c2a5138062fb"),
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
