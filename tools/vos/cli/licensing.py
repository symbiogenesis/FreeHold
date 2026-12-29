# SPDX-License-Identifier: Apache-2.0
"""Run MarkGuard against this checkout's [FreeHold policy](../../../licensing.toml)."""

import sys

from vos.checks import marks
from vos.corpus import find_root


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if any(arg.partition("=")[0] == "--root" for arg in args):
        print("run.py licensing uses this checkout as its root", file=sys.stderr)
        return 2
    from markguard.__main__ import main as run

    return run(["--root", str(find_root()), *args], validate=marks.validate)
